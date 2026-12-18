"""Scenario S4: SYN port scan (S4a fast -T4, S4b slow -T2) targeting Rule R2."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from experiments.ground_truth import GroundTruthLogger


def run_live(
    attacker_ip: str,
    target_ip: str,
    run_id: int,
    gt_path: str | Path,
    mode: str = "S4a",
) -> None:
    """Execute nmap -sS -p 1-1000 with -T4 (S4a) or -T2 (S4b)."""
    gt = GroundTruthLogger(gt_path)
    timing = "-T4" if mode.upper() == "S4A" else "-T2"
    start_ts = time.time()
    subprocess.run(
        ["nmap", "-sS", "-Pn", "-n", "-p", "1-1000", timing, "-S", attacker_ip, target_ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    end_ts = time.time()
    gt.log_event(
        mode.upper(),
        run_id,
        f"port_scan_{timing}",
        "R2",
        attacker_ip,
        target_ip,
        start_ts,
        end_ts,
        {"timing": timing, "ports": "1-1000"},
    )
