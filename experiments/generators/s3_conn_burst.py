"""Scenario S3: Connection burst attack targeting Rule R1."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

from experiments.ground_truth import GroundTruthLogger


def _connect_http(src_ip: str | None, dst_ip: str, port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        if src_ip:
            s.bind((src_ip, 0))
        s.connect((dst_ip, port))
        s.sendall(b"GET / HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n")
        s.recv(256)
    except OSError:
        pass
    finally:
        s.close()


def run_live(
    attacker_ip: str,
    target_ip: str,
    run_id: int,
    gt_path: str | Path,
    count: int = 30,
    span_sec: float = 3.0,
) -> None:
    """Open `count` TCP connections to port 80 over `span_sec` and log ground truth."""
    gt = GroundTruthLogger(gt_path)
    start_ts = time.time()
    threads: list[threading.Thread] = []
    delay = span_sec / max(1, count)
    for _ in range(count):
        th = threading.Thread(target=_connect_http, args=(attacker_ip, target_ip, 80))
        th.start()
        threads.append(th)
        time.sleep(delay)
    for th in threads:
        th.join()
    end_ts = time.time()

    gt.log_event(
        "S3",
        run_id,
        "conn_burst",
        "R1",
        attacker_ip,
        target_ip,
        start_ts,
        end_ts,
        {"count": count, "span_sec": span_sec},
    )
