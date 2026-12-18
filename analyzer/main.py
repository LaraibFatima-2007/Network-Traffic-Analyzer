"""Main analyzer pipeline orchestrating capture, parsing, flow aggregation, rules, and SQLite persistence."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import psutil

from analyzer.capture import LiveCaptureSource, PcapCaptureSource, RawFrame
from analyzer.classifier import classify_packet
from analyzer.config_loader import load_config
from analyzer.db import DatabaseStore
from analyzer.evidence import EvidenceRingBuffer
from analyzer.flow_aggregator import FlowAggregator, FlowRecord
from analyzer.parser import parse_packet
from analyzer.rules import AlertEvent, DetectionEngine

LOGGER = logging.getLogger("analyzer")


class AnalyzerPipeline:
    """Single-thread analysis pipeline consuming RawFrames and persisting to SQLite."""

    def __init__(
        self,
        config: dict[str, Any],
        db_path: str | Path | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        self.config = config
        self.config_path = Path(config_path) if config_path else None
        self._last_cfg_mtime: float | None = (
            self.config_path.stat().st_mtime
            if self.config_path and self.config_path.exists()
            else None
        )

        storage_cfg = config.get("storage", {})
        resolved_db = Path(db_path) if db_path else Path(storage_cfg.get("db_path", "data/analyzer.db"))
        self.batch_interval_sec = float(storage_cfg.get("batch_interval_ms", 200)) / 1000.0
        self.batch_size = int(storage_cfg.get("batch_size", 100))

        self.db = DatabaseStore(resolved_db)
        self.evidence = EvidenceRingBuffer()
        rules_cfg = config.get("rules", {})
        unanswered_sec = float(rules_cfg.get("r2", {}).get("unanswered_timeout_sec", 3.0))
        self.aggregator = FlowAggregator(config.get("timeouts", {}), unanswered_timeout_sec=unanswered_sec)
        self.engine = DetectionEngine(rules_cfg, self.evidence)

        self.packets_processed = 0
        self.parse_errors = 0
        self.alerts_generated = 0
        self.protocol_counts: dict[str, int] = defaultdict(int)

        self._ts_buckets: dict[int, dict[str, Any]] = {}
        self._dirty_ts_secs: set[int] = set()
        self._expired_pending: list[FlowRecord] = []
        self._proc = psutil.Process(os.getpid())
        self._proc.cpu_percent(interval=None)  # prime psutil CPU delta
        self._first_packet_logged = False
        self._last_flush_wall = time.time()
        self._last_cfg_check_wall = time.time()
        self._last_metrics_wall = time.time()

    def close(self) -> None:
        """Flush remaining state and close database."""
        self.flush(force_all=True)
        self.db.close()

    def _maybe_reload_config(self) -> None:
        if self.config_path is None:
            return
        now_wall = time.time()
        if (now_wall - self._last_cfg_check_wall) < 1.0:
            return
        self._last_cfg_check_wall = now_wall
        try:
            mtime = self.config_path.stat().st_mtime
            if self._last_cfg_mtime is None or mtime > self._last_cfg_mtime:
                new_cfg = load_config(self.config_path)
                self.config = new_cfg
                rules_cfg = new_cfg.get("rules", {})
                unanswered = float(rules_cfg.get("r2", {}).get("unanswered_timeout_sec", 3.0))
                self.aggregator.update_config(new_cfg.get("timeouts", {}), unanswered_timeout_sec=unanswered)
                self.engine.update_config(rules_cfg)
                self._last_cfg_mtime = mtime
                self.db.log_event("CONFIG_RELOAD", ts=now_wall, details="Reloaded config.yaml")
                LOGGER.info("Reloaded configuration from %s", self.config_path)
        except Exception as exc:
            LOGGER.warning("Failed to reload config: %s", exc)

    def _update_timeseries_bucket(self, ts: float, proto_label: str, wire_len: int) -> None:
        sec = int(ts)
        bucket = self._ts_buckets.get(sec)
        if bucket is None:
            bucket = {
                "ts_sec": sec,
                "packets_total": 0,
                "bytes_total": 0,
                "pkts_tcp": 0,
                "pkts_udp": 0,
                "pkts_icmp": 0,
                "pkts_dns": 0,
                "pkts_http": 0,
                "pkts_other": 0,
                "iface_seen": 0,
                "iface_dropped": 0,
                "queue_dropped": 0,
                "cpu_pct": 0.0,
                "mem_mb": 0.0,
            }
            self._ts_buckets[sec] = bucket
            # Evict old in-memory buckets beyond last 300s
            if len(self._ts_buckets) > 300:
                oldest = min(self._ts_buckets)
                if oldest != sec:
                    del self._ts_buckets[oldest]

        bucket["packets_total"] += 1
        bucket["bytes_total"] += wire_len
        key = f"pkts_{proto_label.lower()}"
        if key in bucket:
            bucket[key] += 1
        else:
            bucket["pkts_other"] += 1
        self._dirty_ts_secs.add(sec)

    def _attach_resource_stats(self, capture_stats: dict[str, int] | None, ts_sec: int) -> None:
        bucket = self._ts_buckets.get(ts_sec)
        if bucket is None:
            bucket = {
                "ts_sec": ts_sec,
                "packets_total": 0,
                "bytes_total": 0,
                "pkts_tcp": 0,
                "pkts_udp": 0,
                "pkts_icmp": 0,
                "pkts_dns": 0,
                "pkts_http": 0,
                "pkts_other": 0,
                "iface_seen": 0,
                "iface_dropped": 0,
                "queue_dropped": 0,
                "cpu_pct": 0.0,
                "mem_mb": 0.0,
            }
            self._ts_buckets[ts_sec] = bucket

        if capture_stats:
            bucket["iface_seen"] = int(capture_stats.get("iface_seen", 0))
            bucket["iface_dropped"] = int(capture_stats.get("iface_dropped", 0))
            bucket["queue_dropped"] = int(capture_stats.get("queue_dropped", 0))
        bucket["cpu_pct"] = round(float(self._proc.cpu_percent(interval=None)), 2)
        bucket["mem_mb"] = round(self._proc.memory_info().rss / (1024.0 * 1024.0), 2)
        self._dirty_ts_secs.add(ts_sec)

    def process_frame(self, frame: RawFrame, is_live: bool = False) -> list[AlertEvent]:
        """Parse and analyze a single RawFrame; returns generated AlertEvents."""
        pkt = parse_packet(frame.ts, frame.raw_bytes, frame.scapy_pkt)
        if pkt is None:
            self.parse_errors += 1
            return []

        if not self._first_packet_logged:
            self._first_packet_logged = True
            if is_live:
                self.db.log_event("FIRST_PACKET", ts=time.time(), details=f"pkt_ts={pkt.ts:.3f}")

        self.packets_processed += 1
        proto_label = classify_packet(pkt)
        self.protocol_counts[proto_label] += 1

        self.evidence.record(pkt)
        outcome = self.aggregator.process_packet(pkt)
        if outcome.expired_flows:
            self._expired_pending.extend(outcome.expired_flows)

        self._update_timeseries_bucket(pkt.ts, proto_label, pkt.wire_len)

        alerts = self.engine.process(pkt, outcome)
        for alert in alerts:
            # In offline replay, record created_at = trigger_pkt_ts for deterministic delay,
            # or wall clock in live mode for real processing delay O4.
            stored_ts = time.time() if is_live else alert.trigger_pkt_ts
            self.db.insert_alert(alert, created_at=stored_ts)
            self.alerts_generated += 1

        return alerts

    def flush(self, force_all: bool = False, capture_stats: dict[str, int] | None = None) -> None:
        """Persist dirty flows, expired flows, and timeseries rows to SQLite."""
        now_wall = time.time()
        flows_to_write: list[FlowRecord] = []
        if self._expired_pending:
            flows_to_write.extend(self._expired_pending)
            self._expired_pending.clear()

        if force_all:
            flows_to_write.extend(self.aggregator.flush_all())
        else:
            flows_to_write.extend(self.aggregator.drain_dirty_flows())

        if flows_to_write:
            self.db.upsert_flows(flows_to_write, updated_at=now_wall)

        if self._dirty_ts_secs:
            rows = [self._ts_buckets[s] for s in sorted(self._dirty_ts_secs) if s in self._ts_buckets]
            self._dirty_ts_secs.clear()
            self.db.upsert_timeseries_batch(rows)
        elif capture_stats is not None:
            # Ensure telemetry heartbeat row exists even during quiet seconds
            sec_now = int(now_wall)
            self._attach_resource_stats(capture_stats, sec_now)
            rows = [self._ts_buckets[sec_now]]
            self._dirty_ts_secs.discard(sec_now)
            self.db.upsert_timeseries_batch(rows)

        self._last_flush_wall = now_wall

    def run_pcap(self, pcap_path: str | Path) -> dict[str, Any]:
        """Replay an offline .pcap file deterministically through the pipeline."""
        source = PcapCaptureSource(pcap_path)
        self.db.log_event("STARTUP", ts=time.time(), details=f"mode=pcap path={pcap_path}")

        last_ts = 0.0
        for idx, frame in enumerate(source, start=1):
            last_ts = frame.ts
            self.process_frame(frame, is_live=False)
            if idx % self.batch_size == 0:
                self.flush(force_all=False)

        # Final timeout sweep at end of capture + grace margin
        if last_ts > 0.0:
            expired, failed = self.aggregator.sweep_timeouts(last_ts + 0.001)
            if expired:
                self._expired_pending.extend(expired)
            for alert in self.engine.evaluate_pending_timeouts(failed, last_ts + 0.001):
                self.db.insert_alert(alert, created_at=alert.trigger_pkt_ts)
                self.alerts_generated += 1

        self.flush(force_all=True)
        self.db.log_event("SHUTDOWN", ts=time.time(), details=f"packets={self.packets_processed}")
        return {
            "packets_processed": self.packets_processed,
            "parse_errors": self.parse_errors,
            "alerts_generated": self.alerts_generated,
            "protocol_counts": dict(self.protocol_counts),
        }

    def run_live(self, interface: str | None = None, duration_sec: float | None = None) -> None:
        """Run live promiscuous packet capture and real-time analysis."""
        cap_cfg = self.config.get("capture", {})
        iface = interface or str(cap_cfg.get("interface", "eth0"))
        bpf = str(cap_cfg.get("bpf_filter", "ip and (tcp or udp or icmp) and not port 5000"))
        promisc = bool(cap_cfg.get("promisc", True))
        qmax = int(cap_cfg.get("queue_maxsize", 4096))

        source = LiveCaptureSource(iface, bpf_filter=bpf, promisc=promisc, queue_maxsize=qmax)
        stop_flag = False

        def _handle_sig(_signum: int, _frame: Any) -> None:
            nonlocal stop_flag
            stop_flag = True

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

        self.db.log_event("STARTUP", ts=time.time(), details=f"mode=live iface={iface}")
        source.start()
        start_wall = time.time()
        LOGGER.info("Live capture started on %s (BPF: %s)", iface, bpf)

        try:
            while not stop_flag:
                if duration_sec is not None and (time.time() - start_wall) >= duration_sec:
                    break

                frame = source.get_frame(timeout=0.1)
                if frame is not None:
                    self.process_frame(frame, is_live=True)
                else:
                    # Advance idle / unanswered-SYN timeouts using wall time when idle
                    now_ts = time.time()
                    expired, failed = self.aggregator.sweep_timeouts(now_ts)
                    if expired:
                        self._expired_pending.extend(expired)
                    for alert in self.engine.evaluate_pending_timeouts(failed, now_ts):
                        self.db.insert_alert(alert, created_at=time.time())
                        self.alerts_generated += 1

                now_wall = time.time()
                self._maybe_reload_config()

                if (now_wall - self._last_metrics_wall) >= 1.0:
                    self._last_metrics_wall = now_wall
                    self._attach_resource_stats(source.get_stats(), int(now_wall))

                if (now_wall - self._last_flush_wall) >= self.batch_interval_sec:
                    self.flush(force_all=False, capture_stats=source.get_stats())
        finally:
            source.stop()
            self.flush(force_all=True, capture_stats=source.get_stats())
            self.db.log_event("SHUTDOWN", ts=time.time(), details=f"packets={self.packets_processed}")
            LOGGER.info(
                "Live capture stopped. packets=%d alerts=%d protocols=%s",
                self.packets_processed,
                self.alerts_generated,
                dict(self.protocol_counts),
            )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for the analyzer."""
    parser = argparse.ArgumentParser(description="EE-347 Group 5 Network Traffic Analyzer")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--db", default=None, help="Override SQLite database path")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="Capture live packets from interface")
    mode.add_argument("--pcap", default=None, help="Replay an offline .pcap file")
    parser.add_argument("--iface", default=None, help="Override capture interface in live mode")
    parser.add_argument("--duration", type=float, default=None, help="Optional max live run duration (seconds)")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    cfg = load_config(args.config)
    pipeline = AnalyzerPipeline(cfg, db_path=args.db, config_path=args.config)
    try:
        if args.pcap:
            summary = pipeline.run_pcap(args.pcap)
            LOGGER.info("PCAP replay complete: %s", summary)
        else:
            pipeline.run_live(interface=args.iface, duration_sec=args.duration)
    finally:
        pipeline.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
