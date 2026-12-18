"""Scenario S7: Network impairment testing with tc netem (delay, jitter, loss)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from experiments.generators import s1_normal, s3_conn_burst, s4_port_scan


def apply_netem(interface: str, delay_ms: int = 100, jitter_ms: int = 20, loss_pct: float = 0.0) -> None:
    """Configure tc netem qdisc on interface (requires root on Linux VM)."""
    clear_netem(interface)
    cmd = ["tc", "qdisc", "add", "dev", interface, "root", "netem", "delay", f"{delay_ms}ms", f"{jitter_ms}ms"]
    if loss_pct > 0:
        cmd.extend(["loss", f"{loss_pct}%"])
    subprocess.run(cmd, check=True)


def clear_netem(interface: str) -> None:
    """Remove tc netem qdisc from interface."""
    subprocess.run(["tc", "qdisc", "del", "dev", interface, "root"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_live(
    interface: str,
    attacker_ip: str,
    target_ip: str,
    client_ips: tuple[str, str],
    run_id: int,
    gt_path: str | Path,
    loss_pct: float = 0.0,
) -> None:
    """Run S1, S3, and S4a under tc netem impairment (100ms +/-20ms, loss_pct)."""
    apply_netem(interface, delay_ms=100, jitter_ms=20, loss_pct=loss_pct)
    try:
        s1_normal.run_live(target_ip, client_ips, duration_sec=30.0, run_id=run_id, gt_path=gt_path)
        s3_conn_burst.run_live(attacker_ip, target_ip, run_id=run_id, gt_path=gt_path)
        s4_port_scan.run_live(attacker_ip, target_ip, run_id=run_id, gt_path=gt_path, mode="S4a")
    finally:
        clear_netem(interface)
