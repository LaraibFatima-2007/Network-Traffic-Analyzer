"""Unit tests for F3: bidirectional flow aggregation and lifecycle timeouts."""

from __future__ import annotations

from analyzer.flow_aggregator import FlowAggregator, make_canonical_key
from tests.conftest import make_icmp_record, make_tcp_record, make_udp_record


def test_bidirectional_canonical_key_and_direction_accounting() -> None:
    assert make_canonical_key("10.0.0.1", 5000, "10.0.0.2", 80, 6) == make_canonical_key(
        "10.0.0.2", 80, "10.0.0.1", 5000, 6
    )

    agg = FlowAggregator()
    p1 = make_tcp_record("192.168.56.111", "192.168.56.120", 41000, 80, "S", ts=100.0)
    p2 = make_tcp_record("192.168.56.120", "192.168.56.111", 80, 41000, "SA", ts=100.01)
    p3 = make_tcp_record("192.168.56.111", "192.168.56.120", 41000, 80, "A", ts=100.02)

    o1 = agg.process_packet(p1)
    o2 = agg.process_packet(p2)
    o3 = agg.process_packet(p3)

    assert o1.is_new_flow is True
    assert o2.is_new_flow is False
    assert o1.direction == "fwd"
    assert o2.direction == "rev"
    assert o3.direction == "fwd"

    flow = o3.flow
    assert flow.initiator_ip == "192.168.56.111"
    assert flow.responder_ip == "192.168.56.120"
    assert flow.fwd_packets == 2
    assert flow.rev_packets == 1
    assert flow.total_packets == 3
    assert flow.total_bytes == p1.wire_len + p2.wire_len + p3.wire_len
    assert flow.tcp_state == "ESTABLISHED"


def test_idle_grace_and_active_timeouts() -> None:
    agg = FlowAggregator(
        {
            "tcp_idle_sec": 30.0,
            "udp_idle_sec": 15.0,
            "icmp_idle_sec": 15.0,
            "tcp_closed_grace_sec": 5.0,
            "active_timeout_sec": 60.0,
        }
    )

    # UDP idle at 15s
    agg.process_packet(make_udp_record(ts=10.0))
    expired, _ = agg.sweep_timeouts(24.9)
    assert expired == []
    expired, _ = agg.sweep_timeouts(25.0)
    assert len(expired) == 1
    assert expired[0].status == "EXPIRED_IDLE"

    # ICMP idle at 15s
    agg.process_packet(make_icmp_record(ts=30.0))
    expired, _ = agg.sweep_timeouts(45.0)
    assert len(expired) == 1
    assert expired[0].status == "EXPIRED_IDLE"

    # TCP closed grace at 5s
    agg.process_packet(make_tcp_record(sport=42000, flags="S", ts=50.0))
    agg.process_packet(make_tcp_record("192.168.56.120", "192.168.56.110", 80, 42000, "SA", ts=50.01))
    agg.process_packet(make_tcp_record(sport=42000, flags="A", ts=50.02))
    agg.process_packet(make_tcp_record(sport=42000, flags="FA", ts=50.10))
    agg.process_packet(make_tcp_record("192.168.56.120", "192.168.56.110", 80, 42000, "FA", ts=50.11))
    agg.process_packet(make_tcp_record(sport=42000, flags="A", ts=50.12))
    expired, _ = agg.sweep_timeouts(55.12)
    assert len(expired) == 1
    assert expired[0].status == "EXPIRED_GRACE"

    # Active timeout at 60s (keepalives every 25s stay below 30s TCP idle timeout)
    agg.process_packet(make_tcp_record(sport=43000, flags="S", ts=100.0))
    agg.process_packet(make_tcp_record("192.168.56.120", "192.168.56.110", 80, 43000, "SA", ts=100.01))
    agg.process_packet(make_tcp_record(sport=43000, flags="A", ts=100.02))
    agg.process_packet(make_tcp_record(sport=43000, flags="PA", payload=b"keepalive1", ts=125.0))
    agg.process_packet(make_tcp_record(sport=43000, flags="PA", payload=b"keepalive2", ts=150.0))
    expired, _ = agg.sweep_timeouts(160.0)
    assert len(expired) == 1
    assert expired[0].status == "EXPIRED_ACTIVE"
