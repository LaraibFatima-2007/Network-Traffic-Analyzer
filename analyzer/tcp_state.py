"""Student-written passive TCP connection state tracker (F4).

Tracks per-flow TCP state across six required states:
NEW, SYN_ACKED, ESTABLISHED, CLOSED, RESET, FAILED.
"""

from __future__ import annotations

from dataclasses import dataclass

from analyzer.parser import TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN

STATE_NEW = "NEW"
STATE_SYN_ACKED = "SYN_ACKED"
STATE_ESTABLISHED = "ESTABLISHED"
STATE_CLOSED = "CLOSED"
STATE_RESET = "RESET"
STATE_FAILED = "FAILED"

TERMINAL_STATES = {STATE_CLOSED, STATE_RESET, STATE_FAILED}


@dataclass(slots=True)
class TcpTransitionResult:
    """Outcome emitted when a TCP packet or timeout updates flow state."""

    prev_state: str
    new_state: str
    entered_established: bool = False
    entered_failed: bool = False
    is_syn_attempt: bool = False
    is_retransmitted_syn: bool = False


class TcpStateTracker:
    """Passive, event-time TCP state machine for a single bidirectional flow."""

    __slots__ = (
        "state",
        "first_syn_ts",
        "last_event_ts",
        "syn_count",
        "handshake_completed",
        "fin_fwd",
        "fin_rev",
        "both_fins_seen",
        "established_ts",
        "failed_ts",
    )

    def __init__(self, initial_ts: float = 0.0) -> None:
        self.state: str = STATE_NEW
        self.first_syn_ts: float | None = None
        self.last_event_ts: float = initial_ts
        self.syn_count: int = 0
        self.handshake_completed: bool = False
        self.fin_fwd: bool = False
        self.fin_rev: bool = False
        self.both_fins_seen: bool = False
        self.established_ts: float | None = None
        self.failed_ts: float | None = None

    def on_packet(self, direction: str, tcp_flags: int, ts: float) -> TcpTransitionResult:
        """Advance TCP state based on packet direction ('fwd'|'rev') and TCP flags."""
        prev = self.state
        self.last_event_ts = ts

        is_syn = bool(tcp_flags & TCP_SYN)
        is_ack = bool(tcp_flags & TCP_ACK)
        is_rst = bool(tcp_flags & TCP_RST)
        is_fin = bool(tcp_flags & TCP_FIN)

        entered_established = False
        entered_failed = False
        is_syn_attempt = False
        is_retransmitted_syn = False

        # RST handling takes precedence over normal handshake/data transitions
        if is_rst:
            if self.state in (STATE_NEW, STATE_SYN_ACKED) and not self.handshake_completed:
                if self.state != STATE_FAILED:
                    self.state = STATE_FAILED
                    self.failed_ts = ts
                    entered_failed = True
            elif self.state == STATE_ESTABLISHED:
                self.state = STATE_RESET
            return TcpTransitionResult(
                prev_state=prev,
                new_state=self.state,
                entered_failed=entered_failed,
            )

        if self.state == STATE_NEW:
            if is_syn and not is_ack and direction == "fwd":
                if self.first_syn_ts is None:
                    self.first_syn_ts = ts
                    self.syn_count = 1
                    is_syn_attempt = True
                else:
                    # Retransmitted SYN from initiator before peer responds
                    self.syn_count += 1
                    is_retransmitted_syn = True
            elif is_syn and is_ack and direction == "rev":
                self.state = STATE_SYN_ACKED

        elif self.state == STATE_SYN_ACKED:
            if is_ack and not is_syn and direction == "fwd":
                self.state = STATE_ESTABLISHED
                self.handshake_completed = True
                self.established_ts = ts
                entered_established = True
            elif is_syn and not is_ack and direction == "fwd":
                # Late SYN retransmission while SYN-ACK was in flight
                self.syn_count += 1
                is_retransmitted_syn = True

        elif self.state == STATE_ESTABLISHED:
            if is_fin:
                if direction == "fwd":
                    self.fin_fwd = True
                else:
                    self.fin_rev = True
                if self.fin_fwd and self.fin_rev:
                    self.both_fins_seen = True
            elif self.both_fins_seen and is_ack:
                # Final ACK completing the four-way / three-message FIN teardown
                self.state = STATE_CLOSED

        return TcpTransitionResult(
            prev_state=prev,
            new_state=self.state,
            entered_established=entered_established,
            entered_failed=entered_failed,
            is_syn_attempt=is_syn_attempt,
            is_retransmitted_syn=is_retransmitted_syn,
        )

    def check_timeout(self, now: float, unanswered_timeout_sec: float = 3.0) -> TcpTransitionResult | None:
        """Mark unanswered SYN flows as FAILED after unanswered_timeout_sec."""
        if (
            self.state == STATE_NEW
            and self.first_syn_ts is not None
            and (now - self.first_syn_ts) >= unanswered_timeout_sec
        ):
            prev = self.state
            self.state = STATE_FAILED
            self.failed_ts = self.first_syn_ts + unanswered_timeout_sec
            return TcpTransitionResult(
                prev_state=prev,
                new_state=STATE_FAILED,
                entered_failed=True,
            )
        return None
