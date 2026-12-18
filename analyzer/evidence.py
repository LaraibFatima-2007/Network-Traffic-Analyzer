"""Per-source evidence ring buffer, alert evidence selector, and .pcap exporter (F9, E2).

Stores at most 50 packet records per source IP, truncated to the first 96 raw bytes.
"""

from __future__ import annotations

import struct
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from analyzer.classifier import classify_packet
from analyzer.parser import MAX_EVIDENCE_BYTES, PROTO_TCP, TCP_ACK, TCP_RST, TCP_SYN, PacketRecord

MAX_RING_PACKETS = 50
PCAP_GLOBAL_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535
PCAP_LINKTYPE_ETHERNET = 1


@dataclass(slots=True)
class EvidencePacket:
    """Compact packet record retained in the per-source ring buffer."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto_num: int
    protocol: str
    tcp_flags: int
    tcp_flags_str: str
    wire_len: int
    cap_len: int
    raw_bytes: bytes

    @classmethod
    def from_packet_record(cls, pkt: PacketRecord) -> "EvidencePacket":
        raw_slice = pkt.raw_prefix[:MAX_EVIDENCE_BYTES]
        return cls(
            ts=pkt.ts,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            proto_num=pkt.proto_num,
            protocol=classify_packet(pkt),
            tcp_flags=pkt.tcp_flags,
            tcp_flags_str=pkt.tcp_flags_str,
            wire_len=pkt.wire_len,
            cap_len=len(raw_slice),
            raw_bytes=raw_slice,
        )

    def to_db_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "proto_num": self.proto_num,
            "protocol": self.protocol,
            "tcp_flags": self.tcp_flags_str,
            "wire_len": self.wire_len,
            "cap_len": self.cap_len,
            "raw_bytes": self.raw_bytes,
        }


class EvidenceRingBuffer:
    """Maintains a bounded 50-packet ring buffer per source IP (<=96 bytes/packet)."""

    def __init__(self, maxlen: int = MAX_RING_PACKETS) -> None:
        self.maxlen = maxlen
        # Buffer indexed by src_ip for outbound/source-attributed packets AND by dst_ip
        # for peer replies (SYN-ACK, RST) so R1/R2 evidence shows both sides of a handshake/scan.
        self._by_host: dict[str, deque[EvidencePacket]] = defaultdict(
            lambda: deque(maxlen=self.maxlen)
        )

    def record(self, pkt: PacketRecord) -> EvidencePacket:
        """Append packet into the ring buffer for its source (and peer if TCP reply)."""
        ev = EvidencePacket.from_packet_record(pkt)
        self._by_host[pkt.src_ip].append(ev)
        # Keep reverse handshake/RST replies alongside the initiator's buffer too
        if pkt.proto_num == PROTO_TCP and (
            (pkt.tcp_flags & TCP_RST) or ((pkt.tcp_flags & TCP_SYN) and (pkt.tcp_flags & TCP_ACK))
        ):
            if pkt.dst_ip != pkt.src_ip:
                self._by_host[pkt.dst_ip].append(ev)
        return ev

    def get_buffer(self, ip_addr: str) -> list[EvidencePacket]:
        """Return buffered packets for ip_addr in chronological order."""
        return list(self._by_host.get(ip_addr, ()))

    def select_for_r1(
        self,
        src_ip: str,
        dst_ip: str,
        window_start: float,
        limit: int = MAX_RING_PACKETS,
    ) -> list[EvidencePacket]:
        """Select handshake packets (SYN, SYN-ACK, ACK) between src_ip and dst_ip."""
        buf = self.get_buffer(src_ip)
        selected: list[EvidencePacket] = []
        for ev in buf:
            if ev.ts < window_start or ev.proto_num != PROTO_TCP:
                continue
            pair_match = (ev.src_ip == src_ip and ev.dst_ip == dst_ip) or (
                ev.src_ip == dst_ip and ev.dst_ip == src_ip
            )
            if not pair_match:
                continue
            if ev.tcp_flags & (TCP_SYN | TCP_ACK):
                selected.append(ev)
        if not selected:
            selected = [ev for ev in buf if ev.ts >= window_start]
        return selected[-limit:]

    def select_for_r2(
        self,
        src_ip: str,
        dst_ip: str,
        window_start: float,
        limit: int = MAX_RING_PACKETS,
    ) -> list[EvidencePacket]:
        """Select SYN and RST packets spread across as many distinct ports as possible."""
        buf = self.get_buffer(src_ip)
        by_port: dict[int, list[EvidencePacket]] = defaultdict(list)
        fallback: list[EvidencePacket] = []

        for ev in buf:
            if ev.ts < window_start or ev.proto_num != PROTO_TCP:
                continue
            if ev.src_ip == src_ip and ev.dst_ip == dst_ip and (ev.tcp_flags & TCP_SYN):
                by_port[ev.dst_port].append(ev)
            elif ev.src_ip == dst_ip and ev.dst_ip == src_ip and (ev.tcp_flags & TCP_RST):
                by_port[ev.src_port].append(ev)
            elif (ev.src_ip == src_ip and ev.dst_ip == dst_ip) or (
                ev.src_ip == dst_ip and ev.dst_ip == src_ip
            ):
                fallback.append(ev)

        if not by_port:
            return (fallback or buf)[-limit:]

        # Round-robin across distinct ports to maximize port diversity in evidence
        selected: list[EvidencePacket] = []
        port_lists = list(by_port.values())
        idx = 0
        while len(selected) < limit:
            progressed = False
            for plist in port_lists:
                if idx < len(plist):
                    selected.append(plist[idx])
                    progressed = True
                    if len(selected) >= limit:
                        break
            if not progressed:
                break
            idx += 1

        selected.sort(key=lambda e: e.ts)
        return selected

    def select_sampled(
        self,
        src_ip: str,
        window_start: float,
        limit: int = MAX_RING_PACKETS,
    ) -> list[EvidencePacket]:
        """Select evenly spaced packets from src_ip's ring buffer for volume/anomaly alerts."""
        buf = [ev for ev in self.get_buffer(src_ip) if ev.ts >= window_start and ev.src_ip == src_ip]
        if not buf:
            buf = [ev for ev in self.get_buffer(src_ip) if ev.src_ip == src_ip]
        if not buf:
            buf = self.get_buffer(src_ip)
        if len(buf) <= limit:
            return buf
        step = len(buf) / float(limit)
        return [buf[int(i * step)] for i in range(limit)]


def build_pcap_bytes(evidence_rows: list[dict[str, Any]]) -> bytes:
    """Build a valid libpcap binary byte stream from stored evidence_packets rows (E2)."""
    chunks: list[bytes] = [
        struct.pack(
            "<IHHIIII",
            PCAP_GLOBAL_MAGIC,
            PCAP_VERSION_MAJOR,
            PCAP_VERSION_MINOR,
            0,
            0,
            PCAP_SNAPLEN,
            PCAP_LINKTYPE_ETHERNET,
        )
    ]
    for row in evidence_rows:
        raw = bytes(row["raw_bytes"])
        ts = float(row["ts"])
        ts_sec = int(ts)
        ts_usec = int(round((ts - ts_sec) * 1_000_000))
        if ts_usec >= 1_000_000:
            ts_sec += 1
            ts_usec -= 1_000_000
        elif ts_usec < 0:
            ts_usec = 0
        incl_len = len(raw)
        orig_len = max(incl_len, int(row.get("wire_len", incl_len)))
        chunks.append(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len))
        chunks.append(raw)
    return b"".join(chunks)
