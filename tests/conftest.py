"""Shared pytest fixtures and synthetic packet helpers."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]
from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.l2 import Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]

from analyzer.config_loader import DEFAULT_CONFIG
from analyzer.parser import PacketRecord, parse_packet


def make_tcp_record(
    src_ip: str = "192.168.56.110",
    dst_ip: str = "192.168.56.120",
    sport: int = 40000,
    dport: int = 80,
    flags: str = "S",
    ts: float = 1000.0,
    payload: bytes = b"",
    seq: int = 100,
    ack: int = 0,
) -> PacketRecord:
    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240
    )
    if payload:
        pkt = pkt / Raw(load=payload)
    rec = parse_packet(ts, bytes(pkt), pkt)
    assert rec is not None
    return rec


def make_udp_record(
    src_ip: str = "192.168.56.111",
    dst_ip: str = "192.168.56.120",
    sport: int = 50000,
    dport: int = 5201,
    ts: float = 1000.0,
    payload: bytes = b"hello",
) -> PacketRecord:
    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / UDP(
        sport=sport, dport=dport
    ) / Raw(load=payload)
    rec = parse_packet(ts, bytes(pkt), pkt)
    assert rec is not None
    return rec


def make_dns_record(
    src_ip: str = "192.168.56.111",
    dst_ip: str = "192.168.56.120",
    sport: int = 53000,
    dport: int = 53,
    qname: str = "example.com",
    ts: float = 1000.0,
) -> PacketRecord:
    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / UDP(
        sport=sport, dport=dport
    ) / DNS(rd=1, qd=DNSQR(qname=qname, qtype=1))
    rec = parse_packet(ts, bytes(pkt), pkt)
    assert rec is not None
    return rec


def make_icmp_record(
    src_ip: str = "192.168.56.111",
    dst_ip: str = "192.168.56.120",
    icmp_type: int = 8,
    icmp_code: int = 0,
    ts: float = 1000.0,
) -> PacketRecord:
    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / ICMP(
        type=icmp_type, code=icmp_code
    )
    rec = parse_packet(ts, bytes(pkt), pkt)
    assert rec is not None
    return rec


@pytest.fixture
def base_config(tmp_path: Path) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["storage"]["db_path"] = str(tmp_path / "test.db")
    return cfg
