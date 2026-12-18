"""Student-written detection rules R1, R2, R3 and statistical detector E1 (F6-F8, E1).

All rule evaluation uses packet capture timestamps (event time) for deterministic
offline replay and accurate real-time sliding windows.
"""

from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from analyzer.evidence import EvidencePacket, EvidenceRingBuffer
from analyzer.flow_aggregator import FlowProcessOutcome, FlowRecord
from analyzer.parser import PacketRecord


@dataclass(slots=True)
class AlertEvent:
    """Generated explainable alert with supporting evidence packets."""

    rule_id: str
    severity: str
    src_ip: str
    dst_ip: str
    threshold_value: str
    observed_value: str
    observed_numeric: float
    threshold_numeric: float
    explanation: str
    metadata: dict[str, Any]
    trigger_pkt_ts: float
    evidence_packets: list[EvidencePacket] = field(default_factory=list)


@dataclass(slots=True)
class _ScanAttempt:
    flow_id: str
    dst_port: int
    first_syn_ts: float
    syn_count: int = 1
    failed: bool = False
    failed_ts: float | None = None


class DetectionEngine:
    """Evaluates rules R1 (connection burst), R2 (port scan), R3 (volume spike), and E1."""

    def __init__(
        self,
        rules_cfg: dict[str, Any],
        evidence_buffer: EvidenceRingBuffer,
    ) -> None:
        self.evidence = evidence_buffer
        self.cooldown_sec: float = 10.0

        # R1 parameters
        self.r1_n: int = 20
        self.r1_window: float = 5.0

        # R2 parameters
        self.r2_m: int = 15
        self.r2_p: int = 10
        self.r2_window: float = 3.0
        self.r2_ratio: float = 0.80
        self.r2_unanswered_timeout: float = 3.0

        # R3 parameters
        self.r3_b_kbps: float = 500.0
        self.r3_window: float = 5.0

        # E1 parameters
        self.e1_enabled: bool = True
        self.e1_k: float = 3.0
        self.e1_long_window: int = 60
        self.e1_short_window: int = 5
        self.e1_warmup: float = 30.0
        self.e1_min_floor_kbps: float = 100.0
        self.e1_min_conn_floor: int = 5

        self.update_config(rules_cfg)

        # Sliding state
        self._cooldowns: dict[tuple[str, str, str], float] = {}
        self._r1_events: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(deque)
        self._r2_attempts: dict[tuple[str, str], dict[str, _ScanAttempt]] = defaultdict(dict)
        self._r3_windows: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._r3_bytes: dict[str, int] = defaultdict(int)

        # E1 per-source 1-second buckets: src_ip -> {sec_int: [bytes_sum, new_flows_sum]}
        self._e1_first_seen: dict[str, float] = {}
        self._e1_buckets: dict[str, dict[int, list[int]]] = defaultdict(dict)

    def update_config(self, rules_cfg: dict[str, Any]) -> None:
        """Apply updated thresholds from config.yaml dynamically."""
        self.cooldown_sec = float(rules_cfg.get("cooldown_sec", 10.0))

        r1 = rules_cfg.get("r1", {})
        self.r1_n = int(r1.get("n_flows", 20))
        self.r1_window = float(r1.get("window_sec", 5.0))

        r2 = rules_cfg.get("r2", {})
        self.r2_m = int(r2.get("m_syns", 15))
        self.r2_p = int(r2.get("p_ports", 10))
        self.r2_window = float(r2.get("window_sec", 3.0))
        self.r2_ratio = float(r2.get("fail_ratio", 0.80))
        self.r2_unanswered_timeout = float(r2.get("unanswered_timeout_sec", 3.0))

        r3 = rules_cfg.get("r3", {})
        self.r3_b_kbps = float(r3.get("b_kbps", 500.0))
        self.r3_window = float(r3.get("window_sec", 5.0))

        e1 = rules_cfg.get("e1", {})
        self.e1_enabled = bool(e1.get("enabled", True))
        self.e1_k = float(e1.get("k_std", 3.0))
        self.e1_long_window = int(e1.get("long_window_sec", 60))
        self.e1_short_window = int(e1.get("short_window_sec", 5))
        self.e1_warmup = float(e1.get("warmup_sec", 30.0))
        self.e1_min_floor_kbps = float(e1.get("min_floor_kbps", 100.0))
        self.e1_min_conn_floor = int(e1.get("min_conn_floor", 5))

    def _on_cooldown(self, rule_id: str, src_ip: str, dst_ip: str, now: float) -> bool:
        key = (rule_id, src_ip, dst_ip)
        last = self._cooldowns.get(key)
        return last is not None and (now - last) < self.cooldown_sec

    def _mark_cooldown(self, rule_id: str, src_ip: str, dst_ip: str, now: float) -> None:
        self._cooldowns[(rule_id, src_ip, dst_ip)] = now

    @staticmethod
    def _severity_by_ratio(observed: float, threshold: float) -> str:
        if threshold <= 0:
            return "high"
        if observed < 1.5 * threshold:
            return "low"
        if observed <= 3.0 * threshold:
            return "medium"
        return "high"

    def process(self, pkt: PacketRecord, outcome: FlowProcessOutcome) -> list[AlertEvent]:
        """Evaluate all enabled rules for the incoming packet and flow outcome."""
        alerts: list[AlertEvent] = []
        flow = outcome.flow

        # 1. Handle any flows that just timed out as FAILED (R2 unanswered 3s)
        for timed_out_flow, tr in outcome.timeout_failed_flows:
            if tr.entered_failed:
                pair = (timed_out_flow.initiator_ip, timed_out_flow.responder_ip)
                attempt = self._r2_attempts.get(pair, {}).get(timed_out_flow.flow_id)
                if attempt is not None:
                    attempt.failed = True
                    attempt.failed_ts = (
                        timed_out_flow.tcp_tracker.failed_ts
                        if timed_out_flow.tcp_tracker and timed_out_flow.tcp_tracker.failed_ts is not None
                        else pkt.ts
                    )
                    r2_alert = self._evaluate_r2(pair[0], pair[1], pkt.ts)
                    if r2_alert is not None:
                        alerts.append(r2_alert)

        # 2. Evaluate TCP-based rules (R1 and R2)
        if outcome.tcp_transition is not None:
            tr = outcome.tcp_transition
            src_ip = flow.initiator_ip
            dst_ip = flow.responder_ip
            pair = (src_ip, dst_ip)

            # R1: Connection burst (completed handshakes)
            if tr.entered_established:
                r1_alert = self._evaluate_r1(src_ip, dst_ip, flow.flow_id, pkt.ts)
                if r1_alert is not None:
                    alerts.append(r1_alert)

            # R2: Failed-connection scan
            if tr.is_syn_attempt:
                self._r2_attempts[pair][flow.flow_id] = _ScanAttempt(
                    flow_id=flow.flow_id,
                    dst_port=flow.responder_port,
                    first_syn_ts=pkt.ts,
                    syn_count=1,
                )
                r2_alert = self._evaluate_r2(src_ip, dst_ip, pkt.ts)
                if r2_alert is not None:
                    alerts.append(r2_alert)
            elif tr.is_retransmitted_syn:
                attempt = self._r2_attempts.get(pair, {}).get(flow.flow_id)
                if attempt is not None:
                    attempt.syn_count += 1
            elif tr.entered_failed:
                attempt = self._r2_attempts.get(pair, {}).get(flow.flow_id)
                if attempt is not None:
                    attempt.failed = True
                    attempt.failed_ts = pkt.ts
                    r2_alert = self._evaluate_r2(src_ip, dst_ip, pkt.ts)
                    if r2_alert is not None:
                        alerts.append(r2_alert)

        # 3. Evaluate R3: Volume spike per source IP
        r3_alert = self._evaluate_r3(pkt)
        if r3_alert is not None:
            alerts.append(r3_alert)

        # 4. Evaluate E1: Statistical anomaly detector (optional extension)
        if self.e1_enabled:
            alerts.extend(self._evaluate_e1(pkt, outcome.is_new_flow))

        return alerts

    def evaluate_pending_timeouts(self, timeout_failed_flows: list[tuple[FlowRecord, Any]], now: float) -> list[AlertEvent]:
        """Evaluate R2 when timeouts fire during an explicit idle sweep."""
        alerts: list[AlertEvent] = []
        for flow, tr in timeout_failed_flows:
            if tr.entered_failed:
                pair = (flow.initiator_ip, flow.responder_ip)
                attempt = self._r2_attempts.get(pair, {}).get(flow.flow_id)
                if attempt is not None:
                    attempt.failed = True
                    attempt.failed_ts = (
                        flow.tcp_tracker.failed_ts
                        if flow.tcp_tracker and flow.tcp_tracker.failed_ts is not None
                        else now
                    )
                    alert = self._evaluate_r2(pair[0], pair[1], now)
                    if alert is not None:
                        alerts.append(alert)
        return alerts

    def _evaluate_r1(self, src_ip: str, dst_ip: str, flow_id: str, now: float) -> AlertEvent | None:
        dq = self._r1_events[(src_ip, dst_ip)]
        dq.append((now, flow_id))
        cutoff = now - self.r1_window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        count = len(dq)
        if count < self.r1_n or self._on_cooldown("R1", src_ip, dst_ip, now):
            return None

        self._mark_cooldown("R1", src_ip, dst_ip, now)
        sev = self._severity_by_ratio(float(count), float(self.r1_n))
        ev_pkts = self.evidence.select_for_r1(src_ip, dst_ip, window_start=cutoff)
        explanation = (
            f"Connection burst detected: {count} TCP flows from {src_ip} to {dst_ip} "
            f"completed 3-way handshakes within {self.r1_window:.1f}s "
            f"(threshold: {self.r1_n} flows / {self.r1_window:.1f}s)."
        )
        return AlertEvent(
            rule_id="R1",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            threshold_value=f"{self.r1_n} flows / {self.r1_window:.1f}s",
            observed_value=f"{count} flows / {self.r1_window:.1f}s",
            observed_numeric=float(count),
            threshold_numeric=float(self.r1_n),
            explanation=explanation,
            metadata={"completed_flows": count, "window_sec": self.r1_window},
            trigger_pkt_ts=now,
            evidence_packets=ev_pkts,
        )

    def _evaluate_r2(self, src_ip: str, dst_ip: str, now: float) -> AlertEvent | None:
        attempts_map = self._r2_attempts.get((src_ip, dst_ip))
        if not attempts_map:
            return None

        window_start = now - self.r2_window
        history_cutoff = now - (self.r2_window + self.r2_unanswered_timeout + 1.0)

        stale_ids = [
            fid
            for fid, att in attempts_map.items()
            if att.first_syn_ts < history_cutoff and (att.failed_ts is None or att.failed_ts < window_start)
        ]
        for fid in stale_ids:
            del attempts_map[fid]

        # Active attempts: either initiated in window or marked failed within window
        active: list[_ScanAttempt] = []
        for att in attempts_map.values():
            if att.failed and att.failed_ts is not None:
                if att.failed_ts >= window_start:
                    active.append(att)
            elif att.first_syn_ts >= window_start:
                active.append(att)

        total_attempts = len(active)
        if total_attempts < self.r2_m:
            return None

        distinct_ports = len({att.dst_port for att in active})
        if distinct_ports < self.r2_p:
            return None

        failed_attempts = sum(1 for att in active if att.failed)
        fail_ratio = failed_attempts / float(total_attempts)
        if fail_ratio < self.r2_ratio:
            return None

        if self._on_cooldown("R2", src_ip, dst_ip, now):
            return None

        self._mark_cooldown("R2", src_ip, dst_ip, now)
        if distinct_ports < 20:
            sev = "low"
        elif distinct_ports <= 50:
            sev = "medium"
        else:
            sev = "high"

        ev_pkts = self.evidence.select_for_r2(src_ip, dst_ip, window_start=history_cutoff)
        explanation = (
            f"Port scan detected: {src_ip} made {total_attempts} SYN connection attempts "
            f"to {distinct_ports} distinct ports on {dst_ip} within {self.r2_window:.1f}s, "
            f"with {failed_attempts} ({fail_ratio * 100:.1f}%) rejected by RST or unanswered "
            f"(thresholds: >= {self.r2_m} attempts, >= {self.r2_p} ports, >= {self.r2_ratio * 100:.0f}% failed)."
        )
        return AlertEvent(
            rule_id="R2",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            threshold_value=f">={self.r2_m} SYNs, >={self.r2_p} ports, >={self.r2_ratio*100:.0f}% fail ({self.r2_window:.1f}s)",
            observed_value=f"{total_attempts} SYNs, {distinct_ports} ports, {fail_ratio*100:.1f}% fail",
            observed_numeric=float(distinct_ports),
            threshold_numeric=float(self.r2_p),
            explanation=explanation,
            metadata={
                "total_attempts": total_attempts,
                "distinct_ports": distinct_ports,
                "failed_attempts": failed_attempts,
                "fail_ratio": round(fail_ratio, 4),
                "window_sec": self.r2_window,
            },
            trigger_pkt_ts=now,
            evidence_packets=ev_pkts,
        )

    def _evaluate_r3(self, pkt: PacketRecord) -> AlertEvent | None:
        src_ip = pkt.src_ip
        dq = self._r3_windows[src_ip]
        dq.append((pkt.ts, pkt.wire_len))
        self._r3_bytes[src_ip] += pkt.wire_len

        cutoff = pkt.ts - self.r3_window
        while dq and dq[0][0] < cutoff:
            _, old_len = dq.popleft()
            self._r3_bytes[src_ip] -= old_len

        total_bytes = self._r3_bytes[src_ip]
        avg_bps = total_bytes / self.r3_window
        threshold_bps = self.r3_b_kbps * 1000.0

        if avg_bps <= threshold_bps or self._on_cooldown("R3", src_ip, "*", pkt.ts):
            return None

        self._mark_cooldown("R3", src_ip, "*", pkt.ts)
        avg_kbps = avg_bps / 1000.0
        mbps = (avg_bps * 8.0) / 1_000_000.0
        sev = self._severity_by_ratio(avg_kbps, self.r3_b_kbps)

        # Compute per-second byte counters across the window for explainability (Section 4.2)
        n_secs = max(1, int(math.ceil(self.r3_window)))
        sec_end = int(math.floor(pkt.ts))
        sec_buckets = [0] * n_secs
        for ts_val, blen in dq:
            idx = int(math.floor(ts_val)) - (sec_end - n_secs + 1)
            if 0 <= idx < n_secs:
                sec_buckets[idx] += blen

        ev_pkts = self.evidence.select_sampled(src_ip, window_start=cutoff)
        explanation = (
            f"Traffic volume spike detected: {src_ip} sent {total_bytes:,} bytes over {self.r3_window:.1f}s "
            f"(avg {avg_kbps:.1f} KB/s, {mbps:.2f} Mbit/s), exceeding threshold {self.r3_b_kbps:.1f} KB/s. "
            f"Per-second bytes: {sec_buckets}."
        )
        return AlertEvent(
            rule_id="R3",
            severity=sev,
            src_ip=src_ip,
            dst_ip=pkt.dst_ip,
            threshold_value=f"{self.r3_b_kbps:.1f} KB/s ({self.r3_window:.1f}s)",
            observed_value=f"{avg_kbps:.1f} KB/s ({mbps:.2f} Mbit/s)",
            observed_numeric=round(avg_kbps, 2),
            threshold_numeric=self.r3_b_kbps,
            explanation=explanation,
            metadata={
                "total_bytes": total_bytes,
                "avg_kbps": round(avg_kbps, 2),
                "mbps": round(mbps, 3),
                "per_sec_bytes": sec_buckets,
                "window_sec": self.r3_window,
            },
            trigger_pkt_ts=pkt.ts,
            evidence_packets=ev_pkts,
        )

    def _evaluate_e1(self, pkt: PacketRecord, is_new_flow: bool) -> list[AlertEvent]:
        src_ip = pkt.src_ip
        now = pkt.ts
        if src_ip not in self._e1_first_seen:
            self._e1_first_seen[src_ip] = now

        sec_now = int(math.floor(now))
        buckets = self._e1_buckets[src_ip]
        if sec_now not in buckets:
            buckets[sec_now] = [0, 0]
            # Prune buckets older than long_window + short_window + 5s
            prune_before = sec_now - (self.e1_long_window + self.e1_short_window + 5)
            old_keys = [k for k in buckets if k < prune_before]
            for k in old_keys:
                del buckets[k]

        buckets[sec_now][0] += pkt.wire_len
        if is_new_flow:
            buckets[sec_now][1] += 1

        if (now - self._e1_first_seen[src_ip]) < self.e1_warmup:
            return []

        short_w = max(1, self.e1_short_window)
        long_w = max(short_w + 5, self.e1_long_window)

        # Current short window [sec_now - short_w + 1 .. sec_now]
        cur_bytes = sum(buckets.get(s, (0, 0))[0] for s in range(sec_now - short_w + 1, sec_now + 1))
        cur_conns = sum(buckets.get(s, (0, 0))[1] for s in range(sec_now - short_w + 1, sec_now + 1))
        cur_kbps = (cur_bytes / float(short_w)) / 1000.0

        # Baseline sliding short_w samples over prior long_w seconds [sec_now - long_w - short_w .. sec_now - short_w]
        hist_kbps: list[float] = []
        hist_conns: list[float] = []
        base_end = sec_now - short_w
        base_start = max(int(math.floor(self._e1_first_seen[src_ip])), base_end - long_w)
        if (base_end - base_start) < short_w:
            return []

        for end_s in range(base_start + short_w - 1, base_end + 1):
            b_sum = sum(buckets.get(s, (0, 0))[0] for s in range(end_s - short_w + 1, end_s + 1))
            c_sum = sum(buckets.get(s, (0, 0))[1] for s in range(end_s - short_w + 1, end_s + 1))
            hist_kbps.append((b_sum / float(short_w)) / 1000.0)
            hist_conns.append(float(c_sum))

        if len(hist_kbps) < 5:
            return []

        alerts: list[AlertEvent] = []

        # E1 Volume anomaly
        mean_kbps = sum(hist_kbps) / len(hist_kbps)
        var_kbps = sum((x - mean_kbps) ** 2 for x in hist_kbps) / len(hist_kbps)
        std_kbps = math.sqrt(var_kbps)
        dyn_thresh_kbps = max(self.e1_min_floor_kbps, mean_kbps + self.e1_k * std_kbps)

        if cur_kbps > dyn_thresh_kbps and not self._on_cooldown("E1_VOL", src_ip, "*", now):
            self._mark_cooldown("E1_VOL", src_ip, "*", now)
            sev = self._severity_by_ratio(cur_kbps, dyn_thresh_kbps)
            ev_pkts = self.evidence.select_sampled(src_ip, window_start=now - short_w)
            alerts.append(
                AlertEvent(
                    rule_id="E1_VOL",
                    severity=sev,
                    src_ip=src_ip,
                    dst_ip=pkt.dst_ip,
                    threshold_value=f"max({self.e1_min_floor_kbps:.0f}, {mean_kbps:.1f}+{self.e1_k:.1f}*{std_kbps:.1f})={dyn_thresh_kbps:.1f} KB/s",
                    observed_value=f"{cur_kbps:.1f} KB/s ({short_w}s)",
                    observed_numeric=round(cur_kbps, 2),
                    threshold_numeric=round(dyn_thresh_kbps, 2),
                    explanation=(
                        f"Statistical volume anomaly: {src_ip} 5s rate {cur_kbps:.1f} KB/s exceeded "
                        f"60s baseline ({mean_kbps:.1f} + {self.e1_k:.1f} * {std_kbps:.1f} SD, floor {self.e1_min_floor_kbps:.0f} KB/s)."
                    ),
                    metadata={
                        "metric": "bytes_kbps",
                        "mean_kbps": round(mean_kbps, 2),
                        "std_kbps": round(std_kbps, 2),
                        "k": self.e1_k,
                    },
                    trigger_pkt_ts=now,
                    evidence_packets=ev_pkts,
                )
            )

        # E1 Connection-rate anomaly
        mean_c = sum(hist_conns) / len(hist_conns)
        var_c = sum((x - mean_c) ** 2 for x in hist_conns) / len(hist_conns)
        std_c = math.sqrt(var_c)
        dyn_thresh_c = max(float(self.e1_min_conn_floor), mean_c + self.e1_k * std_c)

        if cur_conns > dyn_thresh_c and not self._on_cooldown("E1_CONN", src_ip, "*", now):
            self._mark_cooldown("E1_CONN", src_ip, "*", now)
            sev = self._severity_by_ratio(float(cur_conns), dyn_thresh_c)
            ev_pkts = self.evidence.select_sampled(src_ip, window_start=now - short_w)
            alerts.append(
                AlertEvent(
                    rule_id="E1_CONN",
                    severity=sev,
                    src_ip=src_ip,
                    dst_ip=pkt.dst_ip,
                    threshold_value=f"max({self.e1_min_conn_floor}, {mean_c:.1f}+{self.e1_k:.1f}*{std_c:.1f})={dyn_thresh_c:.1f} flows/{short_w}s",
                    observed_value=f"{cur_conns} flows / {short_w}s",
                    observed_numeric=float(cur_conns),
                    threshold_numeric=round(dyn_thresh_c, 2),
                    explanation=(
                        f"Statistical connection anomaly: {src_ip} opened {cur_conns} flows in {short_w}s, "
                        f"exceeding 60s baseline ({mean_c:.1f} + {self.e1_k:.1f} * {std_c:.1f} SD, floor {self.e1_min_conn_floor})."
                    ),
                    metadata={
                        "metric": "conn_rate",
                        "mean_conns": round(mean_c, 2),
                        "std_conns": round(std_c, 2),
                        "k": self.e1_k,
                    },
                    trigger_pkt_ts=now,
                    evidence_packets=ev_pkts,
                )
            )

        return alerts
