"""Unit tests for F4: all 6 required TCP state tracker cases."""

from __future__ import annotations

from analyzer.parser import TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN
from analyzer.tcp_state import (
    STATE_CLOSED,
    STATE_ESTABLISHED,
    STATE_FAILED,
    STATE_NEW,
    STATE_RESET,
    STATE_SYN_ACKED,
    TcpStateTracker,
)


def test_case1_normal_close() -> None:
    t = TcpStateTracker(initial_ts=10.0)
    assert t.on_packet("fwd", TCP_SYN, 10.0).new_state == STATE_NEW
    assert t.on_packet("rev", TCP_SYN | TCP_ACK, 10.01).new_state == STATE_SYN_ACKED
    tr = t.on_packet("fwd", TCP_ACK, 10.02)
    assert tr.new_state == STATE_ESTABLISHED
    assert tr.entered_established is True

    assert t.on_packet("fwd", TCP_FIN | TCP_ACK, 10.50).new_state == STATE_ESTABLISHED
    assert t.on_packet("rev", TCP_FIN | TCP_ACK, 10.51).new_state == STATE_ESTABLISHED
    assert t.on_packet("fwd", TCP_ACK, 10.52).new_state == STATE_CLOSED


def test_case2_refused_port_immediate_rst() -> None:
    t = TcpStateTracker(initial_ts=20.0)
    assert t.on_packet("fwd", TCP_SYN, 20.0).new_state == STATE_NEW
    tr = t.on_packet("rev", TCP_RST | TCP_ACK, 20.002)
    assert tr.new_state == STATE_FAILED
    assert tr.entered_failed is True


def test_case3_no_reply_3s_timeout() -> None:
    t = TcpStateTracker(initial_ts=30.0)
    assert t.on_packet("fwd", TCP_SYN, 30.0).new_state == STATE_NEW
    assert t.check_timeout(32.5, unanswered_timeout_sec=3.0) is None
    assert t.state == STATE_NEW
    tr = t.check_timeout(33.0, unanswered_timeout_sec=3.0)
    assert tr is not None
    assert tr.new_state == STATE_FAILED
    assert tr.entered_failed is True


def test_case4_mid_flow_rst() -> None:
    t = TcpStateTracker(initial_ts=40.0)
    t.on_packet("fwd", TCP_SYN, 40.0)
    t.on_packet("rev", TCP_SYN | TCP_ACK, 40.01)
    t.on_packet("fwd", TCP_ACK, 40.02)
    assert t.state == STATE_ESTABLISHED

    tr = t.on_packet("rev", TCP_RST, 40.20)
    assert tr.new_state == STATE_RESET
    assert tr.entered_failed is False


def test_case5_retransmitted_syn() -> None:
    t = TcpStateTracker(initial_ts=50.0)
    tr1 = t.on_packet("fwd", TCP_SYN, 50.0)
    assert tr1.is_syn_attempt is True
    assert tr1.is_retransmitted_syn is False

    tr2 = t.on_packet("fwd", TCP_SYN, 51.0)
    assert tr2.new_state == STATE_NEW
    assert tr2.is_syn_attempt is False
    assert tr2.is_retransmitted_syn is True

    tr3 = t.on_packet("fwd", TCP_SYN, 52.0)
    assert tr3.new_state == STATE_NEW
    assert tr3.is_retransmitted_syn is True
    assert t.syn_count == 3


def test_case6_half_open_syn_ack_without_final_ack() -> None:
    t = TcpStateTracker(initial_ts=60.0)
    t.on_packet("fwd", TCP_SYN, 60.0)
    tr = t.on_packet("rev", TCP_SYN | TCP_ACK, 60.01)
    assert tr.new_state == STATE_SYN_ACKED
    assert t.handshake_completed is False
    # Timeout sweep does not mark SYN_ACKED as FAILED nor ESTABLISHED
    assert t.check_timeout(65.0, unanswered_timeout_sec=3.0) is None
    assert t.state == STATE_SYN_ACKED
