"""Scenario S8: Crash/recovery test (S8a) and hping3 load ramp (S8b)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from analyzer.db import get_connection
from experiments.generators import s3_conn_burst


def run_s8a_recovery(
    config_path: str | Path,
    db_path: str | Path,
    iface: str,
    attacker_ip: str,
    target_ip: str,
    gt_path: str | Path,
) -> dict[str, Any]:
    """Start analyzer, inject S3, kill -9 analyzer, restart, and measure recovery + alert retention."""
    cmd = [sys.executable, "-m", "analyzer.main", "--config", str(config_path), "--db", str(db_path), "--live", "--iface", iface]
    proc = subprocess.Popen(cmd)
    time.sleep(2.0)

    s3_conn_burst.run_live(attacker_ip, target_ip, run_id=1, gt_path=gt_path)
    time.sleep(1.0)

    conn = get_connection(db_path, read_only=True)
    alerts_before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    conn.close()

    # Forceful kill (-9 / SIGKILL on POSIX, terminate on Windows)
    sig = getattr(signal, "SIGKILL", signal.SIGTERM)
    os.kill(proc.pid, sig)
    proc.wait()

    restart_ts = time.time()
    proc2 = subprocess.Popen(cmd)
    recovered_ts: float | None = None
    deadline = restart_ts + 15.0

    while time.time() < deadline:
        try:
            conn = get_connection(db_path, read_only=True)
            row = conn.execute(
                "SELECT ts FROM analyzer_events WHERE event_type = 'FIRST_PACKET' AND ts >= ? ORDER BY id DESC LIMIT 1",
                (restart_ts,),
            ).fetchone()
            alerts_after = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            conn.close()
            if row is not None:
                recovered_ts = float(row[0])
                break
        except Exception:
            alerts_after = alerts_before
        time.sleep(0.25)
    else:
        conn = get_connection(db_path, read_only=True)
        alerts_after = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        conn.close()

    proc2.terminate()
    proc2.wait(timeout=5)
    return {
        "alerts_before_crash": int(alerts_before),
        "alerts_after_restart": int(alerts_after),
        "recovery_time_sec": round((recovered_ts - restart_ts), 3) if recovered_ts else None,
        "alerts_retained": int(alerts_after) >= int(alerts_before),
    }


def run_s8b_load_ramp(
    target_ip: str,
    target_port: int = 80,
    rates_pps: tuple[int, ...] = (500, 1000, 2000, 5000),
    duration_sec: int = 15,
) -> list[dict[str, Any]]:
    """Run hping3 -S SYN load ramp at specified packet rates."""
    results: list[dict[str, Any]] = []
    for pps in rates_pps:
        interval_us = max(1, int(round(1_000_000 / float(pps))))
        proc = subprocess.Popen(
            ["hping3", "-S", "-p", str(target_port), "-i", f"u{interval_us}", target_ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        t0 = time.time()
        time.sleep(duration_sec)
        proc.terminate()
        proc.wait()
        results.append({"target_pps": pps, "duration_sec": round(time.time() - t0, 2)})
    return results
