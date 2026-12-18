"""Scenario S2: Benign-but-heavy hard negative (15 parallel HTTP + 3 Mbit/s transfer)."""

from __future__ import annotations

import socket
import subprocess
import threading
import time
from pathlib import Path

from experiments.ground_truth import GroundTruthLogger


def _open_once(src_ip: str | None, dst_ip: str, port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        if src_ip:
            s.bind((src_ip, 0))
        s.connect((dst_ip, port))
        s.sendall(f"GET / HTTP/1.1\r\nHost: {dst_ip}\r\nConnection: close\r\n\r\n".encode())
        s.recv(512)
    except OSError:
        pass
    finally:
        s.close()


def run_live(
    target_ip: str,
    client_ips: tuple[str, str],
    run_id: int,
    gt_path: str | Path,
) -> None:
    """Run S2 hard negatives (below R1=20 and R3=4 Mbps thresholds)."""
    gt = GroundTruthLogger(gt_path)
    start_ts = time.time()

    # 15 parallel short HTTP connections within 3s (R1 threshold is 20)
    threads = [threading.Thread(target=_open_once, args=(client_ips[0], target_ip, 80)) for _ in range(15)]
    for th in threads:
        th.start()
        time.sleep(0.15)
    for th in threads:
        th.join()

    time.sleep(3.0)

    # 3 Mbit/s UDP/TCP transfer for 30s (R3 threshold is ~4 Mbit/s = 500 KB/s)
    subprocess.run(
        ["iperf3", "-c", target_ip, "-B", client_ips[1], "-u", "-b", "3M", "-t", "30"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    gt.log_event("S2", run_id, "benign_heavy", None, client_ips[0], target_ip, start_ts, time.time())
