"""Header parser and PacketRecord builder (F2).

Scapy is used strictly to dissect raw Ethernet/IPv4/TCP/UDP/ICMP/DNS layers.
All record building, truncation, and error handling are student-written.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]
from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.l2 import Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

MAX_EVIDENCE_BYTES = 96
MAX_PAYLOAD_PREFIX = 32


@dataclass(slots=True)
class PacketRecord:
    """Normalized packet representation passed through the analyzer pipeline."""

    ts: float
    src_mac: str
    dst_mac: str
    eth_type: int
    src_ip: str
    dst_ip: str
    proto_num: int
    ip_len: int
    wire_len: int
    ttl: int
    src_port: int
    dst_port: int
    tcp_flags: int
    tcp_flags_str: str
    seq: int
    ack: int
    window: int
    icmp_type: int | None
    icmp_code: int | None
    dns_qname: str | None
    dns_qtype: int | None
    dns_rcode: int | None
    has_valid_dns: bool
    payload_prefix: bytes
    raw_prefix: bytes  # First <= 96 bytes of raw Ethernet frame


def flags_to_str(flags: int) -> str:
    """Convert TCP flag bitmask to compact readable string."""
    parts: list[str] = []
    if flags & TCP_FIN:
        parts.append("F")
    if flags & TCP_SYN:
        parts.append("S")
    if flags & TCP_RST:
        parts.append("R")
    if flags & TCP_PSH:
        parts.append("P")
    if flags & TCP_ACK:
        parts.append("A")
    if flags & TCP_URG:
        parts.append("U")
    return "".join(parts) if parts else "."


def _extract_payload_prefix(layer: Any) -> bytes:
    """Extract up to MAX_PAYLOAD_PREFIX bytes of application payload after L4."""
    payload = getattr(layer, "payload", None)
    if payload is None:
        return b""
    if isinstance(payload, Raw):
        return bytes(payload.load)[:MAX_PAYLOAD_PREFIX]
    try:
        raw = bytes(payload)
        return raw[:MAX_PAYLOAD_PREFIX]
    except Exception:
        return b""


def parse_packet(ts: float, raw_bytes: bytes, scapy_pkt: Any = None) -> PacketRecord | None:
    """Parse an Ethernet/IPv4 frame into a PacketRecord.

    Returns None for non-IPv4, unsupported link layers, or malformed packets
    without raising exceptions (F1/F2 resilience).
    """
    if not raw_bytes and scapy_pkt is None:
        return None

    try:
        pkt = scapy_pkt if scapy_pkt is not None else Ether(raw_bytes)
    except Exception:
        return None

    try:
        wire_len = len(raw_bytes) if raw_bytes else len(bytes(pkt))
        raw_prefix = (raw_bytes if raw_bytes else bytes(pkt))[:MAX_EVIDENCE_BYTES]

        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            src_mac = str(eth.src or "")
            dst_mac = str(eth.dst or "")
            eth_type = int(eth.type or 0)
        else:
            src_mac = ""
            dst_mac = ""
            eth_type = 0x0800 if pkt.haslayer(IP) else 0

        if not pkt.haslayer(IP):
            return None

        ip = pkt[IP]
        if int(getattr(ip, "version", 4)) != 4:
            return None

        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
        proto_num = int(ip.proto)
        ip_len = int(ip.len) if ip.len is not None else wire_len
        ttl = int(ip.ttl) if ip.ttl is not None else 0

        src_port = 0
        dst_port = 0
        tcp_flags = 0
        tcp_flags_str = ""
        seq = 0
        ack = 0
        window = 0
        icmp_type: int | None = None
        icmp_code: int | None = None
        dns_qname: str | None = None
        dns_qtype: int | None = None
        dns_rcode: int | None = None
        has_valid_dns = False
        payload_prefix = b""

        if proto_num == PROTO_TCP and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            tcp_flags = int(tcp.flags)
            tcp_flags_str = flags_to_str(tcp_flags)
            seq = int(tcp.seq)
            ack = int(tcp.ack)
            window = int(tcp.window)
            payload_prefix = _extract_payload_prefix(tcp)

        elif proto_num == PROTO_UDP and pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            payload_prefix = _extract_payload_prefix(udp)

            if (src_port == 53 or dst_port == 53) and pkt.haslayer(DNS):
                dns = pkt[DNS]
                rcode_val = getattr(dns, "rcode", 0)
                dns_rcode = int(rcode_val) if rcode_val is not None else 0
                qr_layer = pkt[DNSQR] if pkt.haslayer(DNSQR) else None
                if qr_layer is None:
                    qd = getattr(dns, "qd", None)
                    if isinstance(qd, (list, tuple)) and qd and isinstance(qd[0], DNSQR):
                        qr_layer = qd[0]
                    elif isinstance(qd, DNSQR):
                        qr_layer = qd

                if qr_layer is not None:
                    qname_raw = getattr(qr_layer, "qname", b"")
                    if isinstance(qname_raw, bytes):
                        dns_qname = qname_raw.decode("utf-8", errors="replace").rstrip(".")
                    else:
                        dns_qname = str(qname_raw).rstrip(".")
                    qtype_val = getattr(qr_layer, "qtype", 0)
                    dns_qtype = int(qtype_val) if qtype_val is not None else 0
                    has_valid_dns = bool(dns_qname)
                else:
                    qdcount_val = getattr(dns, "qdcount", None)
                    qr_val = getattr(dns, "qr", None)
                    if qdcount_val is not None and int(qdcount_val) >= 0 and qr_val in (0, 1):
                        has_valid_dns = True

        elif proto_num == PROTO_ICMP and pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            icmp_type = int(icmp.type)
            icmp_code = int(icmp.code)
            payload_prefix = _extract_payload_prefix(icmp)

        else:
            # Other IPv4 protocols (or truncated TCP/UDP/ICMP missing L4 header)
            if proto_num in (PROTO_TCP, PROTO_UDP, PROTO_ICMP):
                return None

        return PacketRecord(
            ts=float(ts),
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=eth_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto_num=proto_num,
            ip_len=ip_len,
            wire_len=wire_len,
            ttl=ttl,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            tcp_flags_str=tcp_flags_str,
            seq=seq,
            ack=ack,
            window=window,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            dns_qname=dns_qname,
            dns_qtype=dns_qtype,
            dns_rcode=dns_rcode,
            has_valid_dns=has_valid_dns,
            payload_prefix=payload_prefix,
            raw_prefix=raw_prefix,
        )
    except Exception:
        return None
