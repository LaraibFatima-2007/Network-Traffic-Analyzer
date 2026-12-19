"""Unit tests for detection rules R1, R2, R3, statistical E1, and cooldowns."""

from __future__ import annotations

from typing import Any

from analyzer.evidence import EvidenceRingBuffer
from analyzer.flow_aggregator import FlowAggregator
from analyzer.rules import DetectionEngine
from tests.conftest import make_tcp_record, make_udp_record


def _run_packets(agg: FlowAggregator, eng: DetectionEngine, ev: EvidenceRingBuffer, pkts: list[Any]) -> list[Any]:
    alerts = []
    for p in pkts:
        ev.record(p)
        out = agg.process_packet(p)
        alerts.extend(eng.process(p, out))
    return alerts


def test_r1_burst_fires_at_30_and_ignores_15_and_r2(base_config: dict[str, Any]) -> None:
    cfg = base_config["rules"]
    cfg["e1"]["enabled"] = False
    ev = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    eng = DetectionEngine(cfg, ev)

    # Hard negative: 15 completed handshakes in 3s (< N=20)
    pkts_neg = []
    for i in range(15):
        t = 100.0 + i * 0.15
        pkts_neg.append(make_tcp_record("192.168.56.111", "192.168.56.120", 41000 + i, 80, "S", ts=t))
        pkts_neg.append(make_tcp_record("192.168.56.120", "192.168.56.111", 80, 41000 + i, "SA", ts=t + 0.002))
        pkts_neg.append(make_tcp_record("192.168.56.111", "192.168.56.120", 41000 + i, 80, "A", ts=t + 0.004))
    assert _run_packets(agg, eng, ev, pkts_neg) == []

    # Attack: 30 completed handshakes in 3s from attacker -> target
    pkts_atk = []
    for i in range(30):
        t = 200.0 + i * 0.1
        pkts_atk.append(make_tcp_record("192.168.56.110", "192.168.56.120", 45000 + i, 80, "S", ts=t))
        pkts_atk.append(make_tcp_record("192.168.56.120", "192.168.56.110", 80, 45000 + i, "SA", ts=t + 0.002))
        pkts_atk.append(make_tcp_record("192.168.56.110", "192.168.56.120", 45000 + i, 80, "A", ts=t + 0.004))

    alerts = _run_packets(agg, eng, ev, pkts_atk)
    r1_alerts = [a for a in alerts if a.rule_id == "R1"]
    r2_alerts = [a for a in alerts if a.rule_id == "R2"]
    assert len(r1_alerts) == 1  # Cooldown suppresses duplicates in 10s
    assert r2_alerts == []
    assert 1 <= len(r1_alerts[0].evidence_packets) <= 50


def test_r2_scan_fires_and_rejects_retransmit_and_single_port_flood(base_config: dict[str, Any]) -> None:
    cfg = base_config["rules"]
    cfg["e1"]["enabled"] = False
    ev = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    eng = DetectionEngine(cfg, ev)

    # Negative 1: Single flow retransmitting SYN 20 times to port 80
    retrans = [make_tcp_record("192.168.56.111", "192.168.56.120", 41001, 80, "S", ts=10.0 + i * 0.1) for i in range(20)]
    assert _run_packets(agg, eng, ev, retrans) == []

    # Negative 2: SYN flood to ONE port (port 80) from 25 different source ports -> rejected
    one_port = []
    for i in range(25):
        t = 30.0 + i * 0.05
        one_port.append(make_tcp_record("192.168.56.112", "192.168.56.120", 42000 + i, 80, "S", ts=t))
        one_port.append(make_tcp_record("192.168.56.120", "192.168.56.112", 80, 42000 + i, "RA", ts=t + 0.001))
    assert _run_packets(agg, eng, ev, one_port) == []

    # Positive 1: Fast SYN scan across 20 distinct ports with RST replies
    scan_pkts = []
    for i in range(20):
        t = 60.0 + i * 0.05
        scan_pkts.append(make_tcp_record("192.168.56.110", "192.168.56.120", 50000 + i, 1000 + i, "S", ts=t))
        scan_pkts.append(make_tcp_record("192.168.56.120", "192.168.56.110", 1000 + i, 50000 + i, "RA", ts=t + 0.002))

    alerts = _run_packets(agg, eng, ev, scan_pkts)
    r2_alerts = [a for a in alerts if a.rule_id == "R2"]
    assert len(r2_alerts) == 1
    assert r2_alerts[0].severity == "low"  # Triggers immediately at M=15 (< 20 ports -> low)
    assert [a for a in alerts if a.rule_id == "R1"] == []


def test_r2_unanswered_3s_filtered_scan(base_config: dict[str, Any]) -> None:
    cfg = base_config["rules"]
    cfg["e1"]["enabled"] = False
    ev = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    eng = DetectionEngine(cfg, ev)

    # 16 unanswered SYNs across 16 ports at t=100..100.8
    for i in range(16):
        p = make_tcp_record("192.168.56.110", "192.168.56.120", 51000 + i, 2000 + i, "S", ts=100.0 + i * 0.05)
        ev.record(p)
        out = agg.process_packet(p)
        assert eng.process(p, out) == []

    # At t=103.9, all 16 SYNs cross the 3s unanswered timeout
    expired, failed = agg.sweep_timeouts(103.9)
    alerts = eng.evaluate_pending_timeouts(failed, 103.9)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R2"


def test_r3_volume_spike_and_benign_3mbps_separation(base_config: dict[str, Any]) -> None:
    cfg = base_config["rules"]
    cfg["e1"]["enabled"] = False
    ev = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    eng = DetectionEngine(cfg, ev)

    # 3 Mbit/s benign transfer (375 KB/s < 500 KB/s threshold) over 5s
    payload = b"B" * 1400
    benign = [
        make_udp_record("192.168.56.111", "192.168.56.120", ts=10.0 + i * 0.004, payload=payload)
        for i in range(1250)  # ~1.44 KB * 250 pps = ~360 KB/s
    ]
    assert _run_packets(agg, eng, ev, benign) == []

    # 10 Mbit/s UDP spike (~1250 KB/s > 500 KB/s) over 5s
    spike = [
        make_udp_record("192.168.56.110", "192.168.56.120", ts=30.0 + i * 0.0011, payload=payload)
        for i in range(4500)
    ]
    alerts = _run_packets(agg, eng, ev, spike)
    r3_alerts = [a for a in alerts if a.rule_id == "R3"]
    assert len(r3_alerts) == 1
    assert "per_sec_bytes" in r3_alerts[0].metadata


def test_e1_statistical_warmup_and_anomaly(base_config: dict[str, Any]) -> None:
    cfg = base_config["rules"]
    cfg["r3"]["b_kbps"] = 50000.0  # disable R3 interference
    cfg["e1"]["enabled"] = True
    ev = EvidenceRingBuffer()
    agg = FlowAggregator(base_config["timeouts"])
    eng = DetectionEngine(cfg, ev)

    # Steady 20 KB/s baseline for 45 seconds (past 30s warmup, below 100 KB/s floor)
    baseline = [
        make_udp_record("192.168.56.110", "192.168.56.120", ts=1000.0 + sec + step * 0.1, payload=b"A" * 1950)
        for sec in range(45)
        for step in range(10)
    ]
    assert _run_packets(agg, eng, ev, baseline) == []

    # Sudden 300 KB/s burst at t=1046..1048 (above 100 KB/s floor & mean+3*std)
    burst = [
        make_udp_record("192.168.56.110", "192.168.56.120", ts=1046.0 + i * 0.004, payload=b"Z" * 1400)
        for i in range(600)
    ]
    alerts = _run_packets(agg, eng, ev, burst)
    e1_alerts = [a for a in alerts if a.rule_id == "E1_VOL"]
    assert len(e1_alerts) == 1
