"""SQLite WAL storage layer for flows, alerts, evidence packets, and telemetry (F10)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from analyzer.flow_aggregator import FlowRecord
from analyzer.rules import AlertEvent

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS flows (
    flow_id          TEXT PRIMARY KEY,
    canonical_key    TEXT NOT NULL,
    initiator_ip     TEXT NOT NULL,
    initiator_port   INTEGER NOT NULL,
    responder_ip     TEXT NOT NULL,
    responder_port   INTEGER NOT NULL,
    proto_num        INTEGER NOT NULL,
    protocol         TEXT NOT NULL,
    tcp_state        TEXT,
    fwd_packets      INTEGER NOT NULL DEFAULT 0,
    fwd_bytes        INTEGER NOT NULL DEFAULT 0,
    rev_packets      INTEGER NOT NULL DEFAULT 0,
    rev_bytes        INTEGER NOT NULL DEFAULT 0,
    total_packets    INTEGER NOT NULL DEFAULT 0,
    total_bytes      INTEGER NOT NULL DEFAULT 0,
    first_seen       REAL NOT NULL,
    last_seen        REAL NOT NULL,
    duration         REAL NOT NULL DEFAULT 0.0,
    avg_rate_bps     REAL NOT NULL DEFAULT 0.0,
    status           TEXT NOT NULL DEFAULT 'ACTIVE',
    updated_at       REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON flows(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_flows_total_bytes ON flows(total_bytes DESC);
CREATE INDEX IF NOT EXISTS idx_flows_protocol ON flows(protocol);
CREATE INDEX IF NOT EXISTS idx_flows_canonical ON flows(canonical_key);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id             TEXT NOT NULL,
    severity            TEXT NOT NULL,
    src_ip              TEXT NOT NULL,
    dst_ip              TEXT NOT NULL,
    threshold_value     TEXT NOT NULL,
    observed_value      TEXT NOT NULL,
    observed_numeric    REAL NOT NULL,
    threshold_numeric   REAL NOT NULL,
    explanation         TEXT NOT NULL,
    metadata_json       TEXT,
    trigger_pkt_ts      REAL NOT NULL,
    created_at          REAL NOT NULL,
    processing_delay_ms REAL NOT NULL,
    evidence_count      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_src ON alerts(rule_id, src_ip, trigger_pkt_ts);

CREATE TABLE IF NOT EXISTS evidence_packets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id    INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    seq_idx     INTEGER NOT NULL,
    ts          REAL NOT NULL,
    src_ip      TEXT NOT NULL,
    dst_ip      TEXT NOT NULL,
    src_port    INTEGER NOT NULL,
    dst_port    INTEGER NOT NULL,
    proto_num   INTEGER NOT NULL,
    protocol    TEXT NOT NULL,
    tcp_flags   TEXT,
    wire_len    INTEGER NOT NULL,
    cap_len     INTEGER NOT NULL,
    raw_bytes   BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_alert ON evidence_packets(alert_id, seq_idx);

CREATE TABLE IF NOT EXISTS traffic_timeseries (
    ts_sec        INTEGER PRIMARY KEY,
    packets_total INTEGER NOT NULL DEFAULT 0,
    bytes_total   INTEGER NOT NULL DEFAULT 0,
    pkts_tcp      INTEGER NOT NULL DEFAULT 0,
    pkts_udp      INTEGER NOT NULL DEFAULT 0,
    pkts_icmp     INTEGER NOT NULL DEFAULT 0,
    pkts_dns      INTEGER NOT NULL DEFAULT 0,
    pkts_http     INTEGER NOT NULL DEFAULT 0,
    pkts_other    INTEGER NOT NULL DEFAULT 0,
    iface_seen    INTEGER NOT NULL DEFAULT 0,
    iface_dropped INTEGER NOT NULL DEFAULT 0,
    queue_dropped INTEGER NOT NULL DEFAULT 0,
    cpu_pct       REAL NOT NULL DEFAULT 0.0,
    mem_mb        REAL NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS analyzer_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    ts         REAL NOT NULL,
    details    TEXT
);
"""


def get_connection(db_path: str | Path, read_only: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode and busy timeout."""
    path = Path(db_path)
    if not read_only:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    else:
        uri = f"file:{path.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


class DatabaseStore:
    """Writer interface used by the analyzer process to persist flows, alerts, and telemetry."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.conn = get_connection(self.db_path, read_only=False)
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.commit()
        finally:
            self.conn.close()

    def log_event(self, event_type: str, ts: float | None = None, details: str = "") -> None:
        """Record an analyzer lifecycle event (STARTUP, FIRST_PACKET, SHUTDOWN, CONFIG_RELOAD)."""
        self.conn.execute(
            "INSERT INTO analyzer_events (event_type, ts, details) VALUES (?, ?, ?)",
            (event_type, ts if ts is not None else time.time(), details),
        )
        self.conn.commit()

    def upsert_flows(self, flows: list[FlowRecord], updated_at: float | None = None) -> None:
        """Batch-upsert active and expired flows inside a single transaction."""
        if not flows:
            return
        now = updated_at if updated_at is not None else time.time()
        rows = [
            (
                f.flow_id,
                f.canonical_key,
                f.initiator_ip,
                f.initiator_port,
                f.responder_ip,
                f.responder_port,
                f.proto_num,
                f.protocol,
                f.tcp_state,
                f.fwd_packets,
                f.fwd_bytes,
                f.rev_packets,
                f.rev_bytes,
                f.total_packets,
                f.total_bytes,
                f.first_seen,
                f.last_seen,
                f.duration,
                f.avg_rate_bps,
                f.status,
                now,
            )
            for f in flows
        ]
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO flows (
                    flow_id, canonical_key, initiator_ip, initiator_port,
                    responder_ip, responder_port, proto_num, protocol, tcp_state,
                    fwd_packets, fwd_bytes, rev_packets, rev_bytes,
                    total_packets, total_bytes, first_seen, last_seen,
                    duration, avg_rate_bps, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(flow_id) DO UPDATE SET
                    protocol=excluded.protocol,
                    tcp_state=excluded.tcp_state,
                    fwd_packets=excluded.fwd_packets,
                    fwd_bytes=excluded.fwd_bytes,
                    rev_packets=excluded.rev_packets,
                    rev_bytes=excluded.rev_bytes,
                    total_packets=excluded.total_packets,
                    total_bytes=excluded.total_bytes,
                    last_seen=excluded.last_seen,
                    duration=excluded.duration,
                    avg_rate_bps=excluded.avg_rate_bps,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                rows,
            )

    def insert_alert(self, alert: AlertEvent, created_at: float | None = None) -> int:
        """Immediately persist an alert and its 1-50 evidence packets in one transaction."""
        stored_at = created_at if created_at is not None else time.time()
        delay_ms = max(0.0, (stored_at - alert.trigger_pkt_ts) * 1000.0)
        evidence_list = alert.evidence_packets[:50]

        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO alerts (
                    rule_id, severity, src_ip, dst_ip, threshold_value, observed_value,
                    observed_numeric, threshold_numeric, explanation, metadata_json,
                    trigger_pkt_ts, created_at, processing_delay_ms, evidence_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.rule_id,
                    alert.severity,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.threshold_value,
                    alert.observed_value,
                    alert.observed_numeric,
                    alert.threshold_numeric,
                    alert.explanation,
                    json.dumps(alert.metadata),
                    alert.trigger_pkt_ts,
                    stored_at,
                    delay_ms,
                    len(evidence_list),
                ),
            )
            alert_id = int(cur.lastrowid)

            if evidence_list:
                ev_rows = [
                    (
                        alert_id,
                        idx,
                        ev.ts,
                        ev.src_ip,
                        ev.dst_ip,
                        ev.src_port,
                        ev.dst_port,
                        ev.proto_num,
                        ev.protocol,
                        ev.tcp_flags_str,
                        ev.wire_len,
                        ev.cap_len,
                        ev.raw_bytes,
                    )
                    for idx, ev in enumerate(evidence_list)
                ]
                self.conn.executemany(
                    """
                    INSERT INTO evidence_packets (
                        alert_id, seq_idx, ts, src_ip, dst_ip, src_port, dst_port,
                        proto_num, protocol, tcp_flags, wire_len, cap_len, raw_bytes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ev_rows,
                )
        return alert_id

    def upsert_timeseries_batch(self, rows: list[dict[str, Any]]) -> None:
        """Persist 1-second traffic and capacity telemetry buckets."""
        if not rows:
            return
        tuples = [
            (
                int(r["ts_sec"]),
                int(r.get("packets_total", 0)),
                int(r.get("bytes_total", 0)),
                int(r.get("pkts_tcp", 0)),
                int(r.get("pkts_udp", 0)),
                int(r.get("pkts_icmp", 0)),
                int(r.get("pkts_dns", 0)),
                int(r.get("pkts_http", 0)),
                int(r.get("pkts_other", 0)),
                int(r.get("iface_seen", 0)),
                int(r.get("iface_dropped", 0)),
                int(r.get("queue_dropped", 0)),
                float(r.get("cpu_pct", 0.0)),
                float(r.get("mem_mb", 0.0)),
            )
            for r in rows
        ]
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO traffic_timeseries (
                    ts_sec, packets_total, bytes_total, pkts_tcp, pkts_udp,
                    pkts_icmp, pkts_dns, pkts_http, pkts_other,
                    iface_seen, iface_dropped, queue_dropped, cpu_pct, mem_mb
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ts_sec) DO UPDATE SET
                    packets_total=excluded.packets_total,
                    bytes_total=excluded.bytes_total,
                    pkts_tcp=excluded.pkts_tcp,
                    pkts_udp=excluded.pkts_udp,
                    pkts_icmp=excluded.pkts_icmp,
                    pkts_dns=excluded.pkts_dns,
                    pkts_http=excluded.pkts_http,
                    pkts_other=excluded.pkts_other,
                    iface_seen=excluded.iface_seen,
                    iface_dropped=excluded.iface_dropped,
                    queue_dropped=excluded.queue_dropped,
                    cpu_pct=excluded.cpu_pct,
                    mem_mb=excluded.mem_mb
                """,
                tuples,
            )
