"""Packet capture sources (F1): live interface (promisc + BPF) and offline .pcap."""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from scapy.all import AsyncSniffer, PcapReader  # type: ignore[import-untyped]


@dataclass(slots=True)
class RawFrame:
    """Raw frame captured from libpcap or read from a .pcap file."""

    ts: float
    raw_bytes: bytes
    scapy_pkt: Any = None


class CaptureStats:
    """Thread-safe counters for captured, queued, and dropped frames."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.received: int = 0
        self.queued: int = 0
        self.queue_dropped: int = 0
        self.iface_seen: int = 0
        self.iface_dropped: int = 0

    def inc_received(self) -> None:
        with self._lock:
            self.received += 1

    def inc_queued(self) -> None:
        with self._lock:
            self.queued += 1

    def inc_queue_drop(self) -> None:
        with self._lock:
            self.queue_dropped += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "received": self.received,
                "queued": self.queued,
                "queue_dropped": self.queue_dropped,
                "iface_seen": self.iface_seen,
                "iface_dropped": self.iface_dropped,
            }


class LiveCaptureSource:
    """Promiscuous live packet sniffer backed by Scapy AsyncSniffer and a bounded queue."""

    def __init__(
        self,
        interface: str,
        bpf_filter: str = "ip and (tcp or udp or icmp) and not port 5000",
        promisc: bool = True,
        queue_maxsize: int = 4096,
    ) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promisc = promisc
        self.queue: queue.Queue[RawFrame] = queue.Queue(maxsize=max(1, int(queue_maxsize)))
        self.stats = CaptureStats()
        self._sniffer: AsyncSniffer | None = None
        self._running = False

    def _on_packet(self, pkt: Any) -> None:
        self.stats.inc_received()
        ts = float(getattr(pkt, "time", time.time()))
        raw_bytes = bytes(pkt)
        frame = RawFrame(ts=ts, raw_bytes=raw_bytes, scapy_pkt=pkt)
        try:
            self.queue.put_nowait(frame)
            self.stats.inc_queued()
        except queue.Full:
            self.stats.inc_queue_drop()

    def start(self) -> None:
        """Start the asynchronous packet sniffer thread."""
        if self._running:
            return
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.bpf_filter,
            promisc=self.promisc,
            store=False,
            prn=self._on_packet,
        )
        self._sniffer.start()
        self._running = True

    def stop(self) -> None:
        """Stop the live sniffer cleanly."""
        self._running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    def get_frame(self, timeout: float = 0.2) -> RawFrame | None:
        """Pop next captured frame or return None on timeout."""
        try:
            return self.queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stats(self) -> dict[str, int]:
        """Return capture statistics including libpcap drop counters when available."""
        snap = self.stats.snapshot()
        # Attempt to read underlying libpcap stats if AsyncSniffer exposes socket stats
        if self._sniffer is not None:
            sock = getattr(self._sniffer, "sniffer", None)
            if sock is not None and hasattr(sock, "stats"):
                try:
                    st = sock.stats()
                    if isinstance(st, tuple) and len(st) >= 2:
                        snap["iface_seen"] = int(st[0])
                        snap["iface_dropped"] = int(st[1])
                except Exception:
                    pass
        if snap["iface_seen"] == 0:
            snap["iface_seen"] = snap["received"]
        return snap


class PcapCaptureSource:
    """Streaming offline .pcap reader yielding frames with original packet timestamps."""

    def __init__(self, pcap_path: str | Path) -> None:
        self.pcap_path = Path(pcap_path)
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")
        self.stats = CaptureStats()

    def __iter__(self) -> Iterator[RawFrame]:
        with PcapReader(str(self.pcap_path)) as reader:
            for pkt in reader:
                self.stats.inc_received()
                self.stats.inc_queued()
                yield RawFrame(
                    ts=float(getattr(pkt, "time", 0.0)),
                    raw_bytes=bytes(pkt),
                    scapy_pkt=pkt,
                )

    def get_stats(self) -> dict[str, int]:
        snap = self.stats.snapshot()
        snap["iface_seen"] = snap["received"]
        return snap
