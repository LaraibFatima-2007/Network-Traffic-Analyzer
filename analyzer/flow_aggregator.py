"""Student-written bidirectional flow aggregator (F3).

Groups PacketRecords into bidirectional flows with canonical endpoint ordering,
direction tracking, protocol classification, TCP state tracking, and configurable
idle, closed-grace, and active timeouts driven by packet timestamps.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from analyzer.classifier import update_flow_protocol
from analyzer.parser import PROTO_ICMP, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN, PacketRecord
from analyzer.tcp_state import (
    STATE_CLOSED,
    STATE_FAILED,
    STATE_RESET,
    TcpStateTracker,
    TcpTransitionResult,
)


def make_canonical_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto_num: int) -> str:
    """Return deterministic bidirectional canonical key for an IPv4 endpoint pair."""
    ep_a = (src_ip, src_port)
    ep_b = (dst_ip, dst_port)
    if ep_a <= ep_b:
        c1, c2 = ep_a, ep_b
    else:
        c1, c2 = ep_b, ep_a
    return f"{c1[0]}:{c1[1]}-{c2[0]}:{c2[1]}-{proto_num}"


@dataclass
class FlowRecord:
    """Mutable state and metrics for a single bidirectional flow."""

    flow_id: str
    canonical_key: str
    initiator_ip: str
    initiator_port: int
    responder_ip: str
    responder_port: int
    proto_num: int
    protocol: str
    first_seen: float
    last_seen: float
    tcp_tracker: TcpStateTracker | None = None
    fwd_packets: int = 0
    fwd_bytes: int = 0
    rev_packets: int = 0
    rev_bytes: int = 0
    status: str = "ACTIVE"
    dirty: bool = True

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.rev_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.rev_bytes

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def avg_rate_bps(self) -> float:
        dur = self.duration
        if dur <= 0.0:
            return 0.0
        return (self.total_bytes * 8.0) / dur

    @property
    def tcp_state(self) -> str | None:
        return self.tcp_tracker.state if self.tcp_tracker is not None else None

    def to_dict(self, updated_at: float | None = None) -> dict[str, Any]:
        """Serialize flow metrics for database persistence or inspection."""
        return {
            "flow_id": self.flow_id,
            "canonical_key": self.canonical_key,
            "initiator_ip": self.initiator_ip,
            "initiator_port": self.initiator_port,
            "responder_ip": self.responder_ip,
            "responder_port": self.responder_port,
            "proto_num": self.proto_num,
            "protocol": self.protocol,
            "tcp_state": self.tcp_state,
            "fwd_packets": self.fwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "rev_packets": self.rev_packets,
            "rev_bytes": self.rev_bytes,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration": self.duration,
            "avg_rate_bps": self.avg_rate_bps,
            "status": self.status,
            "updated_at": updated_at if updated_at is not None else self.last_seen,
        }


@dataclass(slots=True)
class FlowProcessOutcome:
    """Result returned by FlowAggregator.process_packet."""

    flow: FlowRecord
    direction: str
    is_new_flow: bool
    tcp_transition: TcpTransitionResult | None
    expired_flows: list[FlowRecord]
    timeout_failed_flows: list[tuple[FlowRecord, TcpTransitionResult]]


class FlowAggregator:
    """Aggregates packets into bidirectional flows and manages lifecycle timeouts."""

    def __init__(self, timeouts_cfg: dict[str, Any] | None = None, unanswered_timeout_sec: float = 3.0) -> None:
        cfg = timeouts_cfg or {}
        self.tcp_idle_sec = float(cfg.get("tcp_idle_sec", 30.0))
        self.udp_idle_sec = float(cfg.get("udp_idle_sec", 15.0))
        self.icmp_idle_sec = float(cfg.get("icmp_idle_sec", 15.0))
        self.tcp_closed_grace_sec = float(cfg.get("tcp_closed_grace_sec", 5.0))
        self.active_timeout_sec = float(cfg.get("active_timeout_sec", 60.0))
        self.unanswered_timeout_sec = float(unanswered_timeout_sec)

        self.active_flows: dict[str, FlowRecord] = {}
        self._seq_counters: dict[str, int] = defaultdict(int)
        self._last_sweep_ts: float | None = None

    def update_config(self, timeouts_cfg: dict[str, Any], unanswered_timeout_sec: float | None = None) -> None:
        """Apply updated timeout values dynamically."""
        self.tcp_idle_sec = float(timeouts_cfg.get("tcp_idle_sec", self.tcp_idle_sec))
        self.udp_idle_sec = float(timeouts_cfg.get("udp_idle_sec", self.udp_idle_sec))
        self.icmp_idle_sec = float(timeouts_cfg.get("icmp_idle_sec", self.icmp_idle_sec))
        self.tcp_closed_grace_sec = float(timeouts_cfg.get("tcp_closed_grace_sec", self.tcp_closed_grace_sec))
        self.active_timeout_sec = float(timeouts_cfg.get("active_timeout_sec", self.active_timeout_sec))
        if unanswered_timeout_sec is not None:
            self.unanswered_timeout_sec = float(unanswered_timeout_sec)

    def _idle_limit(self, proto_num: int) -> float:
        if proto_num == PROTO_TCP:
            return self.tcp_idle_sec
        if proto_num == PROTO_UDP:
            return self.udp_idle_sec
        return self.icmp_idle_sec

    def _check_flow_expiry(self, flow: FlowRecord, now: float) -> str | None:
        """Return expiry reason if flow has reached active, grace, or idle timeout."""
        if (now - flow.first_seen) >= self.active_timeout_sec:
            return "EXPIRED_ACTIVE"
        if flow.tcp_tracker is not None and flow.tcp_tracker.state in (
            STATE_CLOSED,
            STATE_RESET,
            STATE_FAILED,
        ):
            if (now - flow.last_seen) >= self.tcp_closed_grace_sec:
                return "EXPIRED_GRACE"
        if (now - flow.last_seen) >= self._idle_limit(flow.proto_num):
            return "EXPIRED_IDLE"
        return None

    def sweep_timeouts(self, now: float) -> tuple[list[FlowRecord], list[tuple[FlowRecord, TcpTransitionResult]]]:
        """Evaluate unanswered-SYN timeouts and expire timed-out active flows at timestamp `now`."""
        expired: list[FlowRecord] = []
        failed_transitions: list[tuple[FlowRecord, TcpTransitionResult]] = []

        keys_to_remove: list[str] = []
        for canon_key, flow in self.active_flows.items():
            if flow.tcp_tracker is not None:
                res = flow.tcp_tracker.check_timeout(now, self.unanswered_timeout_sec)
                if res is not None:
                    flow.dirty = True
                    failed_transitions.append((flow, res))

            reason = self._check_flow_expiry(flow, now)
            if reason is not None:
                flow.status = reason
                flow.dirty = True
                expired.append(flow)
                keys_to_remove.append(canon_key)

        for canon_key in keys_to_remove:
            del self.active_flows[canon_key]

        self._last_sweep_ts = now
        return expired, failed_transitions

    def process_packet(self, pkt: PacketRecord) -> FlowProcessOutcome:
        """Assign packet to a bidirectional flow, update metrics/TCP state, and run periodic sweeps."""
        expired_flows: list[FlowRecord] = []
        timeout_failed_flows: list[tuple[FlowRecord, TcpTransitionResult]] = []

        if self._last_sweep_ts is None:
            self._last_sweep_ts = pkt.ts
        elif (pkt.ts - self._last_sweep_ts) >= 0.5:
            expired_flows, timeout_failed_flows = self.sweep_timeouts(pkt.ts)

        canon_key = make_canonical_key(pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.proto_num)
        flow = self.active_flows.get(canon_key)

        # Check immediate expiry on the target flow before updating it
        if flow is not None:
            reason = self._check_flow_expiry(flow, pkt.ts)
            # If a previously closed/reset TCP flow gets a brand-new SYN, start a new flow instance
            is_fresh_syn = (
                pkt.proto_num == PROTO_TCP
                and bool(pkt.tcp_flags & TCP_SYN)
                and not bool(pkt.tcp_flags & TCP_ACK)
                and flow.tcp_tracker is not None
                and flow.tcp_tracker.state in (STATE_CLOSED, STATE_RESET)
            )
            if reason is not None or is_fresh_syn:
                flow.status = reason or "EXPIRED_GRACE"
                flow.dirty = True
                expired_flows.append(flow)
                del self.active_flows[canon_key]
                flow = None

        is_new_flow = False
        if flow is None:
            is_new_flow = True
            self._seq_counters[canon_key] += 1
            flow_id = f"{canon_key}#{self._seq_counters[canon_key]}"
            tracker = TcpStateTracker(initial_ts=pkt.ts) if pkt.proto_num == PROTO_TCP else None
            flow = FlowRecord(
                flow_id=flow_id,
                canonical_key=canon_key,
                initiator_ip=pkt.src_ip,
                initiator_port=pkt.src_port,
                responder_ip=pkt.dst_ip,
                responder_port=pkt.dst_port,
                proto_num=pkt.proto_num,
                protocol="TCP" if pkt.proto_num == PROTO_TCP else ("UDP" if pkt.proto_num == PROTO_UDP else "ICMP"),
                first_seen=pkt.ts,
                last_seen=pkt.ts,
                tcp_tracker=tracker,
            )
            self.active_flows[canon_key] = flow

        if (pkt.src_ip, pkt.src_port) == (flow.initiator_ip, flow.initiator_port):
            direction = "fwd"
            flow.fwd_packets += 1
            flow.fwd_bytes += pkt.wire_len
        else:
            direction = "rev"
            flow.rev_packets += 1
            flow.rev_bytes += pkt.wire_len

        if pkt.ts > flow.last_seen:
            flow.last_seen = pkt.ts
        flow.protocol = update_flow_protocol(flow.protocol, pkt)
        flow.dirty = True

        tcp_transition: TcpTransitionResult | None = None
        if flow.tcp_tracker is not None:
            tcp_transition = flow.tcp_tracker.on_packet(direction, pkt.tcp_flags, pkt.ts)

        return FlowProcessOutcome(
            flow=flow,
            direction=direction,
            is_new_flow=is_new_flow,
            tcp_transition=tcp_transition,
            expired_flows=expired_flows,
            timeout_failed_flows=timeout_failed_flows,
        )

    def drain_dirty_flows(self) -> list[FlowRecord]:
        """Return active flows modified since the last flush and reset their dirty flags."""
        dirty = [f for f in self.active_flows.values() if f.dirty]
        for f in dirty:
            f.dirty = False
        return dirty

    def flush_all(self) -> list[FlowRecord]:
        """Return all active flows (used on shutdown) without losing state."""
        flows = list(self.active_flows.values())
        for f in flows:
            f.dirty = False
        return flows
