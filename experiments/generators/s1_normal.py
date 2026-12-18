"""Scenario S1: Normal operation baseline (2 benign clients, HTTP GET, DNS, ICMP ping)."""

from __future__ import annotations

import random
import socket
import subprocess
import time
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]

from experiments.ground_truth import GroundTruthLogger


def _send_http_get(src_ip: str | None, dst_ip: str, port: int = 80) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    try:
        if src_ip:
            sock.bind((src_ip, 0))
        sock.connect((dst_ip, port))
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {dst_ip}\r\nConnection: close\r\n\r\n".encode())
        sock.recv(1024)
    except OSError:
        pass
    finally:
        sock.close()


def _send_dns_query(src_ip: str | None, dst_ip: str, qname: str = "lab.ee347.local") -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    try:
        if src_ip:
            sock.bind((src_ip, 0))
        payload = bytes(DNS(rd=1, qd=DNSQR(qname=qname, qtype=1)))
        sock.sendto(payload, (dst_ip, 53))
    except OSError:
        pass
    finally:
        sock.close()


def run_live(
    target_ip: str,
    client_ips: tuple[str, str],
    duration_sec: float,
    run_id: int,
    gt_path: str | Path,
) -> None:
    """Generate S1 normal baseline traffic and log benign window metadata."""
    gt = GroundTruthLogger(gt_path)
    rng = random.Random(run_id)
    start_ts = time.time()
    next_ping = start_ts + 5.0

    while (time.time() - start_ts) < duration_sec:
        src = rng.choice(client_ips)
        _send_http_get(src, target_ip, port=80)
        if rng.random() < 0.35:
            _send_dns_query(src, target_ip)
        now = time.time()
        if now >= next_ping:
            subprocess.run(["ping", "-c", "1", "-W", "1", target_ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            next_ping = now + 5.0
        time.sleep(rng.uniform(0.5, 3.0))

    gt.log_event("S1", run_id, "benign_baseline", None, client_ips[0], target_ip, start_ts, time.time())
