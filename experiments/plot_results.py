"""Generate result tables T1-T3 and Matplotlib graphs G1-G3."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def save_tables(
    t1_rows: list[dict[str, Any]],
    t2_rows: list[dict[str, Any]],
    t3_rows: list[dict[str, Any]],
    out_dir: str | Path = "results/tables",
) -> None:
    """Write Tables T1, T2, and T3 as CSV files."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(t1_rows).to_csv(out / "T1_detection_summary.csv", index=False)
    pd.DataFrame(t2_rows).to_csv(out / "T2_tshark_flow_accuracy.csv", index=False)
    pd.DataFrame(t3_rows).to_csv(out / "T3_baseline_and_capacity.csv", index=False)


def plot_g1_delay_and_capacity(
    delay_by_rule: dict[str, list[float]],
    capacity_df: pd.DataFrame,
    out_path: str | Path = "results/figures/G1_delay_capacity.png",
) -> None:
    """G1: Box plot of processing delay per rule + capture loss & CPU vs offered load."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))

    labels = [k for k, v in delay_by_rule.items() if v]
    data = [delay_by_rule[k] for k in labels]
    if data:
        ax1.boxplot(data, tick_labels=labels, showfliers=True)
        ax1.axhline(200.0, color="red", linestyle="--", linewidth=1, label="200 ms target (O4)")
        ax1.legend(loc="upper right", fontsize=8)
    else:
        ax1.text(0.5, 0.5, "No delay samples", ha="center", va="center")
    ax1.set_title("Processing Delay by Rule")
    ax1.set_ylabel("Delay (ms)")
    ax1.grid(axis="y", alpha=0.3)

    if not capacity_df.empty:
        ax2.plot(capacity_df["offered_pps"], capacity_df["loss_pct"], marker="o", color="tab:red", label="Capture Loss (%)")
        ax2.axhline(1.0, color="tab:red", linestyle="--", linewidth=1, label="1% Loss Target (O6)")
        ax2.set_xlabel("Offered Load (packets/s)")
        ax2.set_ylabel("Capture Loss (%)", color="tab:red")
        ax2_r = ax2.twinx()
        ax2_r.plot(capacity_df["offered_pps"], capacity_df["cpu_pct"], marker="s", color="tab:blue", label="CPU (%)")
        ax2_r.set_ylabel("Analyzer CPU (%)", color="tab:blue")
        ax2.set_title("Capture Loss & CPU vs. Offered Load")
        ax2.grid(alpha=0.3)
    else:
        ax2.text(0.5, 0.5, "No load ramp data", ha="center", va="center")

    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def plot_g2_sensitivity(
    sens_df: pd.DataFrame,
    out_path: str | Path = "results/figures/G2_sensitivity.png",
) -> None:
    """G2: Detection Rate and False-Positive Rate across threshold sweeps (N, P, B)."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    params = ["R1_N", "R2_P", "R3_B"]
    titles = {"R1_N": "R1 Burst N (flows)", "R2_P": "R2 Scan Ports P", "R3_B": "R3 Spike B (KB/s)"}
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))

    for ax, param in zip(axes, params):
        sub = sens_df[sens_df["param"] == param].sort_values("value")
        if sub.empty:
            ax.text(0.5, 0.5, f"No data for {param}", ha="center", va="center")
            continue
        ax.plot(sub["value"], sub["mean_dr"] * 100.0, marker="o", color="tab:green", label="DR (%)")
        ax.plot(sub["value"], sub["mean_fpr"] * 100.0, marker="x", color="tab:red", label="FPR (%)")
        ax.set_title(titles[param])
        ax.set_xlabel("Threshold Value")
        ax.set_ylabel("Rate (%)")
        ax.set_ylim(-5, 105)
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8)

    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def plot_g3_timeline_and_netem(
    timeline_df: pd.DataFrame,
    gt_spans: list[tuple[float, float, str]],
    alert_points: list[tuple[float, str]],
    netem_df: pd.DataFrame,
    out_path: str | Path = "results/figures/G3_timeline_netem.png",
) -> None:
    """G3: S6 timeline with ground-truth shading + alert markers, and netem loss curve."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))

    if not timeline_df.empty:
        t0 = float(timeline_df["ts_sec"].min())
        rel_t = timeline_df["ts_sec"] - t0
        ax1.plot(rel_t, timeline_df["packets_total"], color="tab:blue", linewidth=1.2, label="Packets/s")
        for s_ts, e_ts, label in gt_spans:
            ax1.axvspan(s_ts - t0, e_ts - t0, color="orange", alpha=0.22)
        for a_ts, rule in alert_points:
            ax1.axvline(a_ts - t0, color="red", linestyle="--", linewidth=1.0)
            ax1.text(a_ts - t0, ax1.get_ylim()[1] * 0.9, rule, rotation=90, fontsize=7, color="darkred")
        ax1.set_title("S6 Mixed Traffic Timeline & Detections")
        ax1.set_xlabel("Elapsed Time (s)")
        ax1.set_ylabel("Packets/s")
        ax1.grid(alpha=0.3)
    else:
        ax1.text(0.5, 0.5, "No S6 timeline data", ha="center", va="center")

    if not netem_df.empty:
        ax2.plot(netem_df["loss_pct"], netem_df["dr"] * 100.0, marker="o", color="tab:green", label="Detection Rate (%)")
        ax2.plot(netem_df["loss_pct"], netem_df["fpr"] * 100.0, marker="s", color="tab:red", label="False-Positive Rate (%)")
        ax2.set_title("S7 Detection & FPR vs. NetEm Loss")
        ax2.set_xlabel("Configured Loss (%)")
        ax2.set_ylabel("Percentage (%)")
        ax2.set_ylim(-5, 105)
        ax2.grid(alpha=0.3)
        ax2.legend(fontsize=8)
    else:
        ax2.text(0.5, 0.5, "No netem data", ha="center", va="center")

    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
