"""Single-command experiment runner producing metrics CSVs (T1-T3) and plots (G1-G3)."""

from __future__ import annotations

import argparse
import math
import sqlite3
from pathlib import Path
from typing import Any

import pandas as pd

from analyzer.config_loader import load_config
from analyzer.db import get_connection
from analyzer.main import AnalyzerPipeline
from experiments.evaluator import (
    audit_explainability,
    compare_flows_with_tshark,
    evaluate_run,
    find_tshark,
    run_sensitivity_sweep,
)
from experiments.ground_truth import load_ground_truth
from experiments.pcap_synth import synthesize_scenario_pcap
from experiments.plot_results import (
    plot_g1_delay_and_capacity,
    plot_g2_sensitivity,
    plot_g3_timeline_and_netem,
    save_tables,
)

STATIC_RULES = {"R1", "R2", "R3"}
E1_RULES = {"E1_VOL", "E1_CONN"}


def _fmt_mean_std(vals: list[float], scale: float = 1.0) -> str:
    clean = [v * scale for v in vals if not math.isnan(v)]
    if not clean:
        return "N/A"
    s = pd.Series(clean)
    mean = float(s.mean())
    std = float(s.std(ddof=1)) if len(clean) > 1 else 0.0
    return f"{mean:.2f} +/- {std:.2f} (n={len(clean)})"


def run_offline_suite(
    scenarios: list[str],
    runs_per_scenario: int = 3,
    config_path: str | Path = "config.yaml",
    results_dir: str | Path = "results",
) -> dict[str, Any]:
    """Run synthetic offline pcaps through the analyzer, evaluate vs ground truth & tshark, and plot."""
    cfg = load_config(config_path)
    res_root = Path(results_dir)
    pcaps_dir = res_root / "pcaps"
    gt_dir = res_root / "ground_truth"
    dbs_dir = res_root / "dbs"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)
    dbs_dir.mkdir(parents=True, exist_ok=True)

    has_tshark = find_tshark() is not None
    t1_rows: list[dict[str, Any]] = []
    t2_rows: list[dict[str, Any]] = []
    t3_rows: list[dict[str, Any]] = []
    delay_by_rule: dict[str, list[float]] = {"R1": [], "R2": [], "R3": []}
    sens_inputs: list[tuple[Path, Path]] = []

    s6_timeline_df = pd.DataFrame()
    s6_gt_spans: list[tuple[float, float, str]] = []
    s6_alert_pts: list[tuple[float, str]] = []

    for sc in scenarios:
        sc_upper = sc.upper()
        drs: list[float] = []
        fprs: list[float] = []
        delays: list[float] = []
        latencies: list[float] = []

        e1_drs: list[float] = []
        e1_fprs: list[float] = []

        for run_id in range(1, runs_per_scenario + 1):
            pcap_p = pcaps_dir / f"{sc_upper}_run{run_id}.pcap"
            gt_p = gt_dir / f"{sc_upper}_run{run_id}.jsonl"
            db_p = dbs_dir / f"{sc_upper}_run{run_id}.db"
            if gt_p.exists():
                gt_p.unlink()
            if db_p.exists():
                db_p.unlink()

            dur = 360.0 if sc_upper == "S6" else 60.0
            synthesize_scenario_pcap(sc_upper, run_id, pcap_p, gt_p, duration_sec=dur)
            if run_id == 1 and sc_upper in ("S1", "S2", "S3", "S4A", "S5"):
                sens_inputs.append((pcap_p, gt_p))

            pipe = AnalyzerPipeline(cfg, db_path=db_p)
            try:
                pipe.run_pcap(pcap_p)
            finally:
                pipe.close()

            gt_evs = load_ground_truth(gt_p)
            ev_static = evaluate_run(db_p, gt_evs, rule_filter=STATIC_RULES)
            drs.append(ev_static["detection_rate"])
            fprs.append(ev_static["false_positive_rate"])
            delays.extend(ev_static["delays_ms"])
            latencies.extend(ev_static["latencies_sec"])

            if sc_upper == "S3":
                delay_by_rule["R1"].extend(ev_static["delays_ms"])
            elif sc_upper == "S4A":
                delay_by_rule["R2"].extend(ev_static["delays_ms"])
            elif sc_upper == "S5":
                delay_by_rule["R3"].extend(ev_static["delays_ms"])

            if sc_upper in ("S3", "S5", "S6"):
                ev_e1 = evaluate_run(db_p, gt_evs, rule_filter=E1_RULES)
                e1_drs.append(ev_e1["detection_rate"])
                e1_fprs.append(ev_e1["false_positive_rate"])

            if has_tshark and run_id == 1 and sc_upper in ("S1", "S2", "S3", "S4A", "S5"):
                cmp_res = compare_flows_with_tshark(pcap_p, db_p)
                t2_rows.append(
                    {
                        "capture": cmp_res["pcap"],
                        "total_conversations": cmp_res["total_conversations"],
                        "within_1pct": cmp_res["within_1pct_count"],
                        "accuracy_pct": cmp_res["accuracy_pct"],
                    }
                )

            if sc_upper == "S6" and run_id == 1:
                conn = get_connection(db_p, read_only=True)
                s6_timeline_df = pd.read_sql_query("SELECT ts_sec, packets_total FROM traffic_timeseries ORDER BY ts_sec", conn)
                al_rows = conn.execute("SELECT rule_id, trigger_pkt_ts FROM alerts ORDER BY trigger_pkt_ts").fetchall()
                conn.close()
                s6_gt_spans = [(e.start_ts, e.end_ts, e.expected_rule or "") for e in gt_evs if e.expected_rule]
                s6_alert_pts = [(float(r["trigger_pkt_ts"]), str(r["rule_id"])) for r in al_rows]

            audit_explainability(db_p)

        t1_rows.append(
            {
                "scenario": sc_upper,
                "runs": runs_per_scenario,
                "detection_rate_pct": _fmt_mean_std(drs, scale=100.0),
                "fpr_pct": _fmt_mean_std(fprs, scale=100.0),
                "processing_delay_ms": _fmt_mean_std(delays),
                "detection_latency_s": _fmt_mean_std(latencies),
            }
        )
        if sc_upper in ("S3", "S5", "S6"):
            t3_rows.append(
                {
                    "scenario": sc_upper,
                    "static_dr_pct": _fmt_mean_std(drs, scale=100.0),
                    "static_fpr_pct": _fmt_mean_std(fprs, scale=100.0),
                    "e1_dr_pct": _fmt_mean_std(e1_drs, scale=100.0),
                    "e1_fpr_pct": _fmt_mean_std(e1_fprs, scale=100.0),
                }
            )

    # Synthetic S7 netem loss sweep (0%, 2%, 5%, 10%) for G3
    netem_rows: list[dict[str, Any]] = []
    for loss_pct in (0.0, 2.0, 5.0, 10.0):
        pcap_p = pcaps_dir / f"S7_loss{int(loss_pct)}.pcap"
        gt_p = gt_dir / f"S7_loss{int(loss_pct)}.jsonl"
        db_p = dbs_dir / f"S7_loss{int(loss_pct)}.db"
        if gt_p.exists():
            gt_p.unlink()
        if db_p.exists():
            db_p.unlink()
        synthesize_scenario_pcap("S4A", int(loss_pct) + 1, pcap_p, gt_p, loss_prob=loss_pct / 100.0)
        pipe = AnalyzerPipeline(cfg, db_path=db_p)
        try:
            pipe.run_pcap(pcap_p)
        finally:
            pipe.close()
        ev_n = evaluate_run(db_p, load_ground_truth(gt_p), rule_filter=STATIC_RULES)
        netem_rows.append({"loss_pct": loss_pct, "dr": ev_n["detection_rate"], "fpr": ev_n["false_positive_rate"]})
    netem_df = pd.DataFrame(netem_rows)

    sens_df = run_sensitivity_sweep(sens_inputs, cfg) if sens_inputs else pd.DataFrame()
    save_tables(t1_rows, t2_rows, t3_rows, out_dir=res_root / "tables")

    # Load live S8b capacity CSV if present; never substitute fabricated measurements
    cap_csv = res_root / "tables" / "S8b_capacity.csv"
    cap_df = pd.read_csv(cap_csv) if cap_csv.exists() else pd.DataFrame()
    plot_g1_delay_and_capacity(delay_by_rule, cap_df, out_path=res_root / "figures/G1_delay_capacity.png")
    if not sens_df.empty:
        plot_g2_sensitivity(sens_df, out_path=res_root / "figures/G2_sensitivity.png")
    plot_g3_timeline_and_netem(
        s6_timeline_df,
        s6_gt_spans,
        s6_alert_pts,
        netem_df,
        out_path=res_root / "figures/G3_timeline_netem.png",
    )

    return {
        "t1_rows": t1_rows,
        "t2_rows": t2_rows,
        "t3_rows": t3_rows,
        "sensitivity_rows": len(sens_df),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run EE-347 experiment scenarios and generate tables/plots")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=["S1", "S2", "S3", "S4A", "S4B", "S5", "S6"],
        help="Scenarios to run in offline synthetic mode",
    )
    parser.add_argument("--runs", type=int, default=2, help="Number of runs per scenario")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--results-dir", default="results", help="Output directory for CSVs and plots")
    args = parser.parse_args(argv)

    summary = run_offline_suite(
        scenarios=args.scenarios,
        runs_per_scenario=args.runs,
        config_path=args.config,
        results_dir=args.results_dir,
    )
    print("Experiment suite completed:", summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
