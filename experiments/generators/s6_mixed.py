"""Scenario S6: Mixed normal background + 5 random mixed attacks >=60s apart."""

from __future__ import annotations

import random
import threading
import time
from pathlib import Path

from experiments.generators import s1_normal, s3_conn_burst, s4_port_scan, s5_volume_spike


def run_live(
    attacker_ip: str,
    target_ip: str,
    client_ips: tuple[str, str],
    run_id: int,
    gt_path: str | Path,
    duration_sec: float = 600.0,
) -> None:
    """Run 10-min S1 background concurrently with 5 mixed attacks spaced >=60s apart."""
    bg_thread = threading.Thread(
        target=s1_normal.run_live,
        args=(target_ip, client_ips, duration_sec, run_id, gt_path),
        daemon=True,
    )
    bg_thread.start()

    rng = random.Random(500 + run_id)
    attack_types = [rng.choice(["R1", "R2", "R3"]) for _ in range(5)]
    spacing = duration_sec / 6.0

    for idx, rule in enumerate(attack_types, start=1):
        time.sleep(max(60.0, spacing))
        if rule == "R1":
            s3_conn_burst.run_live(attacker_ip, target_ip, run_id, gt_path, count=30, span_sec=3.0)
        elif rule == "R2":
            s4_port_scan.run_live(attacker_ip, target_ip, run_id, gt_path, mode="S4a")
        else:
            s5_volume_spike.run_live(attacker_ip, target_ip, run_id, gt_path, bandwidth="10M", duration_sec=15)

    bg_thread.join()
