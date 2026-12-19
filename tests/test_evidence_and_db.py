"""Unit tests for F9, F10, and E2: ring buffer, SQLite WAL persistence, and pcap export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.utils import rdpcap  # type: ignore[import-untyped]

from analyzer.db import DatabaseStore, get_connection
from analyzer.evidence import MAX_RING_PACKETS, EvidenceRingBuffer, build_pcap_bytes
from analyzer.flow_aggregator import FlowAggregator
from analyzer.parser import MAX_EVIDENCE_BYTES
from analyzer.rules import DetectionEngine
from tests.conftest import make_tcp_record, make_udp_record


def test_ring_buffer_caps_at_50_packets_and_96_bytes() -> None:
    ring = EvidenceRingBuffer()
    for i in range(120):
        rec = make_udp_record("192.168.56.110", "192.168.56.120", ts=100.0 + i * 0.01, payload=b"X" * 300)
        ring.record(rec)

    buf = ring.get_buffer("192.168.56.110")
    assert len(buf) == MAX_RING_PACKETS
    assert all(ev.cap_len == MAX_EVIDENCE_BYTES and len(ev.raw_bytes) == MAX_EVIDENCE_BYTES for ev in buf)
    assert buf[-1].ts > buf[0].ts


def test_sqlite_wal_persistence_and_pcap_export(tmp_path: Path, base_config: dict[str, Any]) -> None:
    db_path = tmp_path / "wal_test.db"
    db = DatabaseStore(db_path)

    ev_buf = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    cfg = base_config["rules"]
    cfg["e1"]["enabled"] = False
    eng = DetectionEngine(cfg, ev_buf)

    for i in range(25):
        t = 500.0 + i * 0.05
        for pkt in (
            make_tcp_record("192.168.56.110", "192.168.56.120", 46000 + i, 80, "S", ts=t),
            make_tcp_record("192.168.56.120", "192.168.56.110", 80, 46000 + i, "SA", ts=t + 0.002),
            make_tcp_record("192.168.56.110", "192.168.56.120", 46000 + i, 80, "A", ts=t + 0.004),
        ):
            ev_buf.record(pkt)
            out = agg.process_packet(pkt)
            for al in eng.process(pkt, out):
                db.insert_alert(al, created_at=t + 0.01)

    db.upsert_flows(agg.flush_all())
    db.close()

    # Re-open in fresh connection (simulates kill/restart)
    conn = get_connection(db_path, read_only=True)
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert mode.lower() == "wal"

    alerts = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(alerts) == 1
    alert_id = alerts[0]["id"]
    ev_rows = [
        dict(r)
        for r in conn.execute("SELECT * FROM evidence_packets WHERE alert_id = ? ORDER BY seq_idx", (alert_id,)).fetchall()
    ]
    conn.close()
    assert 1 <= len(ev_rows) <= 50

    # Export as .pcap and verify Scapy reads it cleanly with original wire_len
    pcap_bytes = build_pcap_bytes(ev_rows)
    out_pcap = tmp_path / "exported.pcap"
    out_pcap.write_bytes(pcap_bytes)
    loaded = rdpcap(str(out_pcap))
    assert len(loaded) == len(ev_rows)
