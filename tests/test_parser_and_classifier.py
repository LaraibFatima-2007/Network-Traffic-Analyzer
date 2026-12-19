"""Unit tests for F2 (parser) and F5 (protocol classifier)."""

from __future__ import annotations

from scapy.layers.inet import IP, TCP  # type: ignore[import-untyped]
from scapy.layers.l2 import ARP, Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]

from analyzer.classifier import classify_packet, update_flow_protocol
from analyzer.parser import MAX_EVIDENCE_BYTES, PROTO_ICMP, PROTO_TCP, PROTO_UDP, parse_packet
from tests.conftest import make_dns_record, make_icmp_record, make_tcp_record, make_udp_record


def test_parse_tcp_http_and_96b_truncation() -> None:
    payload = b"GET /index.html HTTP/1.1\r\nHost: 192.168.56.120\r\n" + (b"A" * 200)
    rec = make_tcp_record(dport=8080, flags="PA", payload=payload, seq=500, ack=100)
    assert rec.proto_num == PROTO_TCP
    assert rec.src_port == 40000
    assert rec.dst_port == 8080
    assert rec.seq == 500
    assert rec.ack == 100
    assert len(rec.raw_prefix) == MAX_EVIDENCE_BYTES
    assert rec.wire_len > MAX_EVIDENCE_BYTES
    assert classify_packet(rec) == "HTTP"


def test_http_all_prefixes_classified_by_payload_not_port() -> None:
    for prefix in (b"GET /", b"POST /api", b"HEAD /", b"PUT /item", b"HTTP/1.1 200 OK"):
        rec = make_tcp_record(dport=9000, flags="PA", payload=prefix + b" rest")
        assert classify_packet(rec) == "HTTP"

    # Port 80 without HTTP payload remains TCP
    non_http = make_tcp_record(dport=80, flags="PA", payload=b"\x00\x01\x02BINARY")
    assert classify_packet(non_http) == "TCP"


def test_dns_classification_requires_udp53_and_valid_dns_payload() -> None:
    dns_rec = make_dns_record(qname="nust.edu.pk")
    assert dns_rec.proto_num == PROTO_UDP
    assert dns_rec.has_valid_dns is True
    assert dns_rec.dns_qname == "nust.edu.pk"
    assert classify_packet(dns_rec) == "DNS"

    # Port 53 with non-DNS garbage payload must NOT blindly classify as DNS
    fake_53 = make_udp_record(dport=53, payload=b"\xff")
    assert classify_packet(fake_53) == "UDP"


def test_icmp_and_flow_upgrade() -> None:
    icmp_rec = make_icmp_record(icmp_type=8, icmp_code=0)
    assert icmp_rec.proto_num == PROTO_ICMP
    assert icmp_rec.icmp_type == 8
    assert icmp_rec.icmp_code == 0
    assert classify_packet(icmp_rec) == "ICMP"

    syn = make_tcp_record(dport=80, flags="S")
    http = make_tcp_record(dport=80, flags="PA", payload=b"GET / HTTP/1.1\r\n")
    ack = make_tcp_record(dport=80, flags="A")
    label = update_flow_protocol(None, syn)
    assert label == "TCP"
    label = update_flow_protocol(label, http)
    assert label == "HTTP"
    label = update_flow_protocol(label, ack)
    assert label == "HTTP"


def test_non_ipv4_and_malformed_packets_return_none_safely() -> None:
    arp = Ether() / ARP()
    assert parse_packet(1000.0, bytes(arp), arp) is None
    assert parse_packet(1000.0, b"\x00\x01\x02") is None
    # Truncated TCP inside IPv4
    bad_ip = Ether() / IP(src="1.1.1.1", dst="2.2.2.2", proto=6) / Raw(load=b"\x01\x02")
    assert parse_packet(1000.0, bytes(bad_ip)) is None
