"""Student-written protocol classifier (F5).

Classifies packets and flows into: TCP, UDP, ICMP, DNS, HTTP, or 'other'
using IPv4 protocol headers and parsed application payload checks (never ports alone).
"""

from __future__ import annotations

from analyzer.parser import PROTO_ICMP, PROTO_TCP, PROTO_UDP, PacketRecord

HTTP_PREFIXES: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"HTTP/1.",
)


def classify_packet(pkt: PacketRecord) -> str:
    """Classify a single PacketRecord into TCP, UDP, ICMP, DNS, HTTP, or 'other'."""
    if pkt.proto_num == PROTO_ICMP:
        return "ICMP"

    if pkt.proto_num == PROTO_UDP:
        if (pkt.src_port == 53 or pkt.dst_port == 53) and pkt.has_valid_dns:
            return "DNS"
        return "UDP"

    if pkt.proto_num == PROTO_TCP:
        if pkt.payload_prefix.startswith(HTTP_PREFIXES):
            return "HTTP"
        return "TCP"

    return "other"


def update_flow_protocol(current_label: str | None, pkt: PacketRecord) -> str:
    """Determine flow-level protocol label, preserving app-level HTTP/DNS upgrades."""
    pkt_label = classify_packet(pkt)
    if current_label in ("HTTP", "DNS"):
        return current_label
    if pkt_label in ("HTTP", "DNS"):
        return pkt_label
    return current_label or pkt_label
