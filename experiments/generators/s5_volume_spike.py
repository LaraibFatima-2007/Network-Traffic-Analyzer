"""Scenario S5: High-volume UDP traffic spike (5 and 10 Mbit/s) targeting Rule R3."""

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
    bandwidth: str = "10M",
    duration_sec: int = 20,
) -> None:
    """Run iperf3 UDP flood at `bandwidth` (e.g. 5M or 10M) for `duration_sec`."""
    gt = GroundTruthLogger(gt_path)
    start_ts = time.time()
    subprocess.run(
        ["iperf3", "-c", target_ip, "-B", attacker_ip, "-u", "-b", bandwidth, "-t", str(duration_sec)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    end_ts = time.time()
    gt.log_event(
        "S5",
        run_id,
        "volume_spike",
        "R3",
        attacker_ip,
        target_ip,
        start_ts,
        end_ts,
        {"bandwidth": bandwidth, "duration_sec": duration_sec},
    )
