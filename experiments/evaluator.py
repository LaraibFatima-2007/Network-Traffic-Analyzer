"""Experiment evaluator: DR, FPR, delay, latency, tshark comparison (O1/F2), and sensitivity sweep."""

from __future__ import annotations

import copy
import math
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pandas as pd

from analyzer.config_loader import load_config
from analyzer.db import get_connection
from analyzer.main import AnalyzerPipeline
from experiments.ground_truth import GroundTruthEvent, load_ground_truth

CONV_LINE_RE = re.compile(
    r"^\s*([0-9.]+):(\d+)\s+<->\s+([0-9.]+):(\d+)\s+"
    r"(\d+)\s+([0-9.,]+)\s*(bytes|B|kB|KB|MB|GB)?\s+"
    r"(\d+)\s+([0-9.,]+)\s*(bytes|B|kB|KB|MB|GB)?\s+"
    r"(\d+)\s+([0-9.,]+)\s*(bytes|B|kB|KB|MB|GB)?"
)

_UNIT_MULT = {
    None: 1.0,
    "": 1.0,
    "B": 1.0,
    "BYTES": 1.0,
    "KB": 1_000.0,
    "MB": 1_000_000.0,
    "GB": 1_000_000_000.0,
}


def _parse_tshark_bytes(val_str: str, unit: str | None) -> int:
    num = float(val_str.replace(",", ""))
    mult = _UNIT_MULT.get((unit or "").upper(), 1.0)
    return int(round(num * mult))


def find_tshark() -> str | None:
    """Locate tshark executable on PATH or standard Windows Wireshark directory."""
    exe = shutil.which("tshark")
    if exe:
        return exe
    win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if win_default.exists():
        return str(win_default)
    return None


def parse_tshark_conversations(pcap_path: str | Path, proto: str = "tcp") -> dict[str, tuple[int, int]]:
    """Run `tshark -r <pcap> -q -z conv,<proto>` and return {canonical_key: (packets, bytes)}."""
    tshark_bin = find_tshark()
    if not tshark_bin:
        raise FileNotFoundError("tshark executable not found on PATH or standard install path")

    proto_num = 6 if proto.lower() == "tcp" else 17
    cmd = [tshark_bin, "-r", str(pcap_path), "-q", "-z", f"conv,{proto.lower()}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)

    results: dict[str, tuple[int, int]] = {}
    for line in proc.stdout.splitlines():
        m = CONV_LINE_RE.match(line)
        if not m:
            continue
        ip_a, port_a, ip_b, port_b = m.group(1), int(m.group(2)), m.group(3), int(m.group(4))
        total_frames = int(m.group(11))
        total_bytes = _parse_tshark_bytes(m.group(12), m.group(13))
        ep_a = (ip_a, port_a)
        ep_b = (ip_b, port_b)
        c1, c2 = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        canon = f"{c1[0]}:{c1[1]}-{c2[0]}:{c2[1]}-{proto_num}"
        results[canon] = (total_frames, total_bytes)
    return results


def compare_flows_with_tshark(
    pcap_path: str | Path,
    db_path: str | Path,
    tolerance: float = 0.01,
) -> dict[str, Any]:
    """Compare analyzer SQLite flow counters against tshark -z conv,tcp and -z conv,udp (O1)."""
    tshark_tcp = parse_tshark_conversations(pcap_path, "tcp")
    tshark_udp = parse_tshark_conversations(pcap_path, "udp")
    ref_convs = {**tshark_tcp, **tshark_udp}

    conn = get_connection(db_path, read_only=True)
    try:
        rows = conn.execute(
            """
            SELECT canonical_key, SUM(total_packets) AS pkts, SUM(total_bytes) AS bytes
            FROM flows
            WHERE proto_num IN (6, 17)
            GROUP BY canonical_key
            """
        ).fetchall()
    finally:
        conn.close()

    our_convs = {r["canonical_key"]: (int(r["pkts"]), int(r["bytes"])) for r in rows}

    matched_within_tol = 0
    per_conv: list[dict[str, Any]] = []
    for key, (ref_p, ref_b) in ref_convs.items():
        our_p, our_b = our_convs.get(key, (0, 0))
        pkt_err = abs(our_p - ref_p) / float(max(1, ref_p))
        byte_err = abs(our_b - ref_b) / float(max(1, ref_b))
        ok = pkt_err <= tolerance and byte_err <= tolerance
        if ok:
            matched_within_tol += 1
        per_conv.append(
            {
                "canonical_key": key,
                "tshark_packets": ref_p,
                "our_packets": our_p,
                "tshark_bytes": ref_b,
                "our_bytes": our_b,
                "pkt_err_pct": round(pkt_err * 100.0, 4),
                "byte_err_pct": round(byte_err * 100.0, 4),
                "within_1pct": ok,
            }
        )

    total_ref = len(ref_convs)
    accuracy_pct = (matched_within_tol / float(total_ref) * 100.0) if total_ref > 0 else 100.0
    return {
        "pcap": Path(pcap_path).name,
        "total_conversations": total_ref,
        "within_1pct_count": matched_within_tol,
        "accuracy_pct": round(accuracy_pct, 2),
        "details": per_conv,
    }


def evaluate_run(
    db_path: str | Path,
    gt_events: list[GroundTruthEvent],
    rule_filter: set[str] | None = None,
    window_sec: float = 10.0,
) -> dict[str, Any]:
    """Evaluate a single run's SQLite alerts against its ground-truth events."""
    conn = get_connection(db_path, read_only=True)
    try:
        alert_rows = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY trigger_pkt_ts ASC").fetchall()]
        ts_rows = [dict(r) for r in conn.execute("SELECT * FROM traffic_timeseries ORDER BY ts_sec ASC").fetchall()]
    finally:
        conn.close()

    if rule_filter is not None:
        alert_rows = [a for a in alert_rows if a["rule_id"] in rule_filter]

    attack_events = [ev for ev in gt_events if ev.expected_rule is not None]
    if rule_filter is not None:
        # Map E1 comparisons to R1/R3 ground-truth events if requested
        attack_events = [
            ev
            for ev in attack_events
            if ev.expected_rule in rule_filter
            or ("E1_CONN" in rule_filter and ev.expected_rule == "R1")
            or ("E1_VOL" in rule_filter and ev.expected_rule == "R3")
        ]

    matched_alert_ids: set[int] = set()
    tp_count = 0
    latencies_sec: list[float] = []
    delays_ms: list[float] = []

    for ev in attack_events:
        match = None
        for al in alert_rows:
            if al["id"] in matched_alert_ids:
                continue
            rule_matches = al["rule_id"] == ev.expected_rule
            if not rule_matches and rule_filter is not None:
                if ev.expected_rule == "R1" and al["rule_id"] == "E1_CONN":
                    rule_matches = True
                elif ev.expected_rule == "R3" and al["rule_id"] == "E1_VOL":
                    rule_matches = True
            if not rule_matches:
                continue
            if al["src_ip"] != ev.src_ip:
                continue
            if ev.expected_rule in ("R1", "R2") and al["dst_ip"] != ev.dst_ip:
                continue
            if ev.start_ts <= float(al["trigger_pkt_ts"]) <= (ev.end_ts + 5.0):
                match = al
                break
        if match is not None:
            matched_alert_ids.add(int(match["id"]))
            tp_count += 1
            latencies_sec.append(max(0.0, float(match["trigger_pkt_ts"]) - ev.start_ts))
            delays_ms.append(float(match["processing_delay_ms"]))

    # Determine run time span for 10s attack-free windows (O3)
    all_ts = [float(r["ts_sec"]) for r in ts_rows]
    all_ts.extend(float(a["trigger_pkt_ts"]) for a in alert_rows)
    all_ts.extend(ev.start_ts for ev in gt_events)
    all_ts.extend(ev.end_ts for ev in gt_events)

    if all_ts:
        t_min = math.floor(min(all_ts))
        t_max = math.ceil(max(all_ts))
    else:
        t_min, t_max = 0, int(window_sec)

    attack_free_windows = 0
    fp_windows = 0
    fp_alerts_total = 0

    t = float(t_min)
    while t < float(t_max):
        w_end = t + window_sec
        has_attack = any(
            not (ev.end_ts + 5.0 < t or ev.start_ts > w_end) for ev in attack_events
        )
        if not has_attack:
            attack_free_windows += 1
            win_alerts = [
                a for a in alert_rows if t <= float(a["trigger_pkt_ts"]) < w_end
            ]
            if win_alerts:
                fp_windows += 1
                fp_alerts_total += len(win_alerts)
        t += window_sec

    dr = (tp_count / float(len(attack_events))) if attack_events else float("nan")
    fpr = (fp_windows / float(attack_free_windows)) if attack_free_windows > 0 else 0.0
    attack_free_hours = (attack_free_windows * window_sec) / 3600.0
    fp_per_hour = (fp_alerts_total / attack_free_hours) if attack_free_hours > 0 else 0.0

    return {
        "injected_events": len(attack_events),
        "true_positives": tp_count,
        "detection_rate": dr,
        "attack_free_windows": attack_free_windows,
        "fp_windows": fp_windows,
        "false_positive_rate": fpr,
        "false_alerts_per_hour": fp_per_hour,
        "median_delay_ms": float(pd.Series(delays_ms).median()) if delays_ms else float("nan"),
        "median_latency_sec": float(pd.Series(latencies_sec).median()) if latencies_sec else float("nan"),
        "delays_ms": delays_ms,
        "latencies_sec": latencies_sec,
        "total_alerts": len(alert_rows),
    }


def run_sensitivity_sweep(
    pcaps_and_gts: list[tuple[Path, Path]],
    base_config: dict[str, Any],
) -> pd.DataFrame:
    """Replay saved pcaps while varying N (R1), P (R2), and B (R3) for graph G2."""
    records: list[dict[str, Any]] = []
    sweeps = [
        ("R1_N", "r1", "n_flows", [10, 15, 20, 25, 30, 40], {"R1"}),
        ("R2_P", "r2", "p_ports", [3, 5, 10, 15, 25, 40], {"R2"}),
        ("R3_B", "r3", "b_kbps", [200.0, 350.0, 500.0, 750.0, 1000.0], {"R3"}),
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        for param_name, section, field_key, values, rule_set in sweeps:
            for val in values:
                cfg = copy.deepcopy(base_config)
                cfg["rules"][section][field_key] = val
                cfg["rules"]["e1"]["enabled"] = False
                drs: list[float] = []
                fprs: list[float] = []
                for idx, (pcap_p, gt_p) in enumerate(pcaps_and_gts):
                    db_p = Path(tmpdir) / f"{param_name}_{val}_{idx}.db"
                    pipe = AnalyzerPipeline(cfg, db_path=db_p)
                    try:
                        pipe.run_pcap(pcap_p)
                    finally:
                        pipe.close()
                    gt_evs = load_ground_truth(gt_p)
                    res = evaluate_run(db_p, gt_evs, rule_filter=rule_set)
                    if not math.isnan(res["detection_rate"]):
                        drs.append(res["detection_rate"])
                    fprs.append(res["false_positive_rate"])

                records.append(
                    {
                        "param": param_name,
                        "value": val,
                        "mean_dr": float(pd.Series(drs).mean()) if drs else float("nan"),
                        "mean_fpr": float(pd.Series(fprs).mean()) if fprs else 0.0,
                    }
                )
    return pd.DataFrame(records)


def audit_explainability(db_path: str | Path) -> dict[str, Any]:
    """Verify Objective O5: 100% of alerts carry rule, threshold, observed, explanation, and 1-50 evidence."""
    conn = get_connection(db_path, read_only=True)
    try:
        rows = conn.execute("SELECT * FROM alerts").fetchall()
    finally:
        conn.close()
    total = len(rows)
    valid = 0
    for r in rows:
        has_fields = (
            bool(r["rule_id"])
            and bool(r["threshold_value"])
            and bool(r["observed_value"])
            and bool(r["explanation"])
            and (1 <= int(r["evidence_count"]) <= 50)
        )
        if has_fields:
            valid += 1
    return {
        "total_alerts": total,
        "explainable_alerts": valid,
        "pass_pct": (valid / float(total) * 100.0) if total > 0 else 100.0,
    }
