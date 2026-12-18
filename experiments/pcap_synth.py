"""Deterministic Scapy packet and .pcap builder for offline S1-S7 evaluation and tests."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore[import-untyped]
from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.l2 import Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]
from scapy.utils import wrpcap  # type: ignore[import-untyped]

from experiments.ground_truth import GroundTruthLogger

MAC_CLIENT_1 = "02:00:00:00:01:11"
MAC_CLIENT_2 = "02:00:00:00:01:12"
MAC_ATTACKER = "02:00:00:00:01:10"
MAC_SERVER = "02:00:00:00:01:20"

IP_CLIENT_1 = "192.168.56.111"
IP_CLIENT_2 = "192.168.56.112"
IP_ATTACKER = "192.168.56.110"
IP_TARGET = "192.168.56.120"


def _pkt_with_ts(pkt: Any, ts: float) -> Any:
    pkt.time = float(ts)
    return pkt


def build_tcp_handshake_and_http(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    start_ts: float,
    src_mac: str = MAC_CLIENT_1,
    dst_mac: str = MAC_SERVER,
    http_path: str = "/index.html",
    payload_bytes: int = 200,
    close_gracefully: bool = True,
    rtt: float = 0.004,
) -> tuple[list[Any], float]:
    """Generate a complete TCP handshake, HTTP GET/200 exchange, and optional FIN teardown."""
    pkts: list[Any] = []
    t = start_ts

    # SYN
    pkts.append(
        _pkt_with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="S", seq=1000, ack=0, window=64240),
            t,
        )
    )
    t += rtt / 2.0
    # SYN-ACK
    pkts.append(
        _pkt_with_ts(
            Ether(src=dst_mac, dst=src_mac)
            / IP(src=dst_ip, dst=src_ip)
            / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001, window=65160),
            t,
        )
    )
    t += rtt / 2.0
    # ACK
    pkts.append(
        _pkt_with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001, window=64240),
            t,
        )
    )
    t += 0.001
    # HTTP GET
    req = f"GET {http_path} HTTP/1.1\r\nHost: {dst_ip}\r\n\r\n".encode()
    pkts.append(
        _pkt_with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001, window=64240)
            / Raw(load=req),
            t,
        )
    )
    t += rtt
    # HTTP 200 OK
    resp_body = b"X" * max(0, payload_bytes)
    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\n\r\n".encode() + resp_body
    pkts.append(
        _pkt_with_ts(
            Ether(src=dst_mac, dst=src_mac)
            / IP(src=dst_ip, dst=src_ip)
            / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1001 + len(req), window=65160)
            / Raw(load=resp),
            t,
        )
    )
    if close_gracefully:
        t += 0.002
        pkts.append(
            _pkt_with_ts(
                Ether(src=src_mac, dst=dst_mac)
                / IP(src=src_ip, dst=dst_ip)
                / TCP(sport=sport, dport=dport, flags="FA", seq=1001 + len(req), ack=2001 + len(resp)),
                t,
            )
        )
        t += rtt / 2.0
        pkts.append(
            _pkt_with_ts(
                Ether(src=dst_mac, dst=src_mac)
                / IP(src=dst_ip, dst=src_ip)
                / TCP(sport=dport, dport=sport, flags="FA", seq=2001 + len(resp), ack=1002 + len(req)),
                t,
            )
        )
        t += rtt / 2.0
        pkts.append(
            _pkt_with_ts(
                Ether(src=src_mac, dst=dst_mac)
                / IP(src=src_ip, dst=dst_ip)
                / TCP(sport=sport, dport=dport, flags="A", seq=1002 + len(req), ack=2002 + len(resp)),
                t,
            )
        )
    return pkts, t


def build_dns_exchange(
    src_ip: str,
    dst_ip: str,
    sport: int,
    start_ts: float,
    qname: str = "lab.ee347.local",
    src_mac: str = MAC_CLIENT_1,
    dst_mac: str = MAC_SERVER,
) -> list[Any]:
    """Generate a UDP/53 DNS query and response pair."""
    q = _pkt_with_ts(
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=src_ip, dst=dst_ip)
        / UDP(sport=sport, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname=qname, qtype=1)),
        start_ts,
    )
    r = _pkt_with_ts(
        Ether(src=dst_mac, dst=src_mac)
        / IP(src=dst_ip, dst=src_ip)
        / UDP(sport=53, dport=sport)
        / DNS(
            id=0x1234,
            qr=1,
            aa=1,
            rd=1,
            ra=1,
            rcode=0,
            qd=DNSQR(qname=qname, qtype=1),
            an=DNSRR(rrname=qname, ttl=60, rdata=dst_ip),
        ),
        start_ts + 0.002,
    )
    return [q, r]


def build_icmp_ping(
    src_ip: str,
    dst_ip: str,
    seq: int,
    start_ts: float,
    src_mac: str = MAC_CLIENT_1,
    dst_mac: str = MAC_SERVER,
) -> list[Any]:
    """Generate an ICMP echo request and reply."""
    req = _pkt_with_ts(
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=src_ip, dst=dst_ip)
        / ICMP(type=8, code=0, id=100, seq=seq)
        / Raw(load=b"EE347PING" * 4),
        start_ts,
    )
    rep = _pkt_with_ts(
        Ether(src=dst_mac, dst=src_mac)
        / IP(src=dst_ip, dst=src_ip)
        / ICMP(type=0, code=0, id=100, seq=seq)
        / Raw(load=b"EE347PING" * 4),
        start_ts + 0.002,
    )
    return [req, rep]


def build_normal_background(
    start_ts: float,
    duration_sec: float,
    rng: random.Random,
    sport_base: int = 40000,
) -> list[Any]:
    """Generate S1-style normal HTTP/DNS/ICMP background from two benign clients."""
    pkts: list[Any] = []
    clients = [(IP_CLIENT_1, MAC_CLIENT_1), (IP_CLIENT_2, MAC_CLIENT_2)]
    sport = sport_base
    t = start_ts
    while t < start_ts + duration_sec:
        ip_c, mac_c = rng.choice(clients)
        sport += 1
        http_pkts, _ = build_tcp_handshake_and_http(
            ip_c, IP_TARGET, sport, 80, t, src_mac=mac_c, payload_bytes=250
        )
        pkts.extend(http_pkts)
        if rng.random() < 0.4:
            sport += 1
            pkts.extend(build_dns_exchange(ip_c, IP_TARGET, sport, t + 0.05, src_mac=mac_c))
        t += rng.uniform(0.6, 2.5)

    # Ping every 5s
    ping_t = start_ts + 1.0
    seq = 1
    while ping_t < start_ts + duration_sec:
        pkts.extend(build_icmp_ping(IP_CLIENT_1, IP_TARGET, seq, ping_t, src_mac=MAC_CLIENT_1))
        seq += 1
        ping_t += 5.0

    pkts.sort(key=lambda p: float(p.time))
    return pkts


def build_conn_burst(
    src_ip: str,
    dst_ip: str,
    start_ts: float,
    count: int = 30,
    span_sec: float = 3.0,
    sport_base: int = 45000,
) -> tuple[list[Any], float]:
    """Generate S3 connection burst of `count` completed TCP handshakes over `span_sec`."""
    pkts: list[Any] = []
    step = span_sec / max(1, count)
    end_ts = start_ts
    for i in range(count):
        t = start_ts + i * step
        c_pkts, finish_t = build_tcp_handshake_and_http(
            src_ip, dst_ip, sport_base + i, 80, t, src_mac=MAC_ATTACKER, payload_bytes=64
        )
        pkts.extend(c_pkts)
        end_ts = max(end_ts, finish_t)
    pkts.sort(key=lambda p: float(p.time))
    return pkts, end_ts


def build_port_scan(
    src_ip: str,
    dst_ip: str,
    start_ts: float,
    num_ports: int = 40,
    span_sec: float = 1.2,
    closed_rst: bool = True,
    loss_prob: float = 0.0,
    rng: random.Random | None = None,
    sport_base: int = 50000,
) -> tuple[list[Any], float]:
    """Generate S4 SYN port scan across `num_ports` distinct destination ports."""
    pkts: list[Any] = []
    step = span_sec / max(1, num_ports)
    end_ts = start_ts
    r = rng or random.Random(42)

    for i in range(num_ports):
        t = start_ts + i * step
        dport = 1000 + i
        sport = sport_base + (i % 1000)
        if r.random() >= loss_prob:
            pkts.append(
                _pkt_with_ts(
                    Ether(src=MAC_ATTACKER, dst=MAC_SERVER)
                    / IP(src=src_ip, dst=dst_ip)
                    / TCP(sport=sport, dport=dport, flags="S", seq=3000 + i),
                    t,
                )
            )
            if closed_rst and r.random() >= loss_prob:
                rst_t = t + 0.002
                pkts.append(
                    _pkt_with_ts(
                        Ether(src=MAC_SERVER, dst=MAC_ATTACKER)
                        / IP(src=dst_ip, dst=src_ip)
                        / TCP(sport=dport, dport=sport, flags="RA", seq=0, ack=3001 + i),
                        rst_t,
                    )
                )
                end_ts = max(end_ts, rst_t)
        end_ts = max(end_ts, t)
    pkts.sort(key=lambda p: float(p.time))
    return pkts, end_ts


def build_udp_volume_stream(
    src_ip: str,
    dst_ip: str,
    start_ts: float,
    rate_mbps: float = 10.0,
    duration_sec: float = 6.0,
    payload_bytes: int = 1400,
    src_mac: str = MAC_ATTACKER,
) -> tuple[list[Any], float]:
    """Generate a constant-bitrate UDP volume stream (for S2 3Mbps and S5 5/10Mbps)."""
    pkts: list[Any] = []
    bytes_per_pkt = 14 + 20 + 8 + payload_bytes
    bytes_per_sec = (rate_mbps * 1_000_000.0) / 8.0
    pps = max(1.0, bytes_per_sec / bytes_per_pkt)
    dt = 1.0 / pps
    payload = b"V" * payload_bytes

    t = start_ts
    end_ts = start_ts + duration_sec
    while t < end_ts:
        pkts.append(
            _pkt_with_ts(
                Ether(src=src_mac, dst=MAC_SERVER)
                / IP(src=src_ip, dst=dst_ip)
                / UDP(sport=52010, dport=5201)
                / Raw(load=payload),
                t,
            )
        )
        t += dt
    return pkts, end_ts


def synthesize_scenario_pcap(
    scenario: str,
    run_id: int,
    pcap_path: str | Path,
    gt_path: str | Path,
    base_ts: float = 1_700_000_000.0,
    duration_sec: float = 60.0,
    loss_prob: float = 0.0,
) -> Path:
    """Create a complete deterministic offline .pcap + ground truth JSONL for S1-S7."""
    rng = random.Random(1000 + run_id)
    gt = GroundTruthLogger(gt_path)
    all_pkts: list[Any] = []

    sc = scenario.upper()
    if sc == "S1":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
    elif sc == "S2":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
        # 15 parallel short HTTP connections in 3s (below R1=20)
        b_pkts, _ = build_conn_burst(IP_CLIENT_1, IP_TARGET, base_ts + 5.0, count=15, span_sec=3.0, sport_base=41000)
        all_pkts.extend(b_pkts)
        # 3 Mbit/s UDP transfer (below R3=500 KB/s = 4 Mbit/s)
        u_pkts, _ = build_udp_volume_stream(IP_CLIENT_2, IP_TARGET, base_ts + 15.0, rate_mbps=3.0, duration_sec=10.0, src_mac=MAC_CLIENT_2)
        all_pkts.extend(u_pkts)
    elif sc == "S3":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
        s_t = base_ts + 10.0
        b_pkts, e_t = build_conn_burst(IP_ATTACKER, IP_TARGET, s_t, count=30, span_sec=3.0)
        all_pkts.extend(b_pkts)
        gt.log_event(sc, run_id, "conn_burst", "R1", IP_ATTACKER, IP_TARGET, s_t, e_t, {"count": 30, "span": 3.0})
    elif sc == "S4A":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
        s_t = base_ts + 10.0
        p_pkts, e_t = build_port_scan(IP_ATTACKER, IP_TARGET, s_t, num_ports=50, span_sec=1.5, closed_rst=True, loss_prob=loss_prob)
        all_pkts.extend(p_pkts)
        gt.log_event(sc, run_id, "port_scan_fast", "R2", IP_ATTACKER, IP_TARGET, s_t, e_t, {"ports": 50})
    elif sc == "S4B":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
        s_t = base_ts + 5.0
        # Slow scan: 20 ports over 40s (~0.5 ports/sec) evades 3s window
        p_pkts, e_t = build_port_scan(IP_ATTACKER, IP_TARGET, s_t, num_ports=20, span_sec=40.0, closed_rst=True)
        all_pkts.extend(p_pkts)
        gt.log_event(sc, run_id, "port_scan_slow", "R2", IP_ATTACKER, IP_TARGET, s_t, e_t, {"ports": 20, "span": 40.0})
    elif sc == "S5":
        all_pkts.extend(build_normal_background(base_ts, duration_sec, rng))
        s_t = base_ts + 10.0
        v_pkts, e_t = build_udp_volume_stream(IP_ATTACKER, IP_TARGET, s_t, rate_mbps=8.0, duration_sec=6.0)
        all_pkts.extend(v_pkts)
        gt.log_event(sc, run_id, "volume_spike", "R3", IP_ATTACKER, IP_TARGET, s_t, e_t, {"rate_mbps": 8.0})
    elif sc == "S6":
        # Mixed background + 5 attacks >= 60s apart (total 360s)
        total_dur = max(duration_sec, 360.0)
        all_pkts.extend(build_normal_background(base_ts, total_dur, rng))
        # Also give attacker steady low-rate baseline so E1 warm-up (30s) stabilizes
        low_pkts, _ = build_udp_volume_stream(IP_ATTACKER, IP_TARGET, base_ts, rate_mbps=0.1, duration_sec=35.0)
        all_pkts.extend(low_pkts)

        attacks = [
            ("R1", base_ts + 45.0),
            ("R2", base_ts + 115.0),
            ("R3", base_ts + 185.0),
            ("R1", base_ts + 255.0),
            ("R2", base_ts + 320.0),
        ]
        for idx, (rule, atk_t) in enumerate(attacks):
            if rule == "R1":
                pk, et = build_conn_burst(IP_ATTACKER, IP_TARGET, atk_t, count=28, span_sec=2.5, sport_base=46000 + idx * 100)
                all_pkts.extend(pk)
                gt.log_event(sc, run_id, "conn_burst", "R1", IP_ATTACKER, IP_TARGET, atk_t, et)
            elif rule == "R2":
                pk, et = build_port_scan(IP_ATTACKER, IP_TARGET, atk_t, num_ports=35, span_sec=1.2, sport_base=51000 + idx * 100)
                all_pkts.extend(pk)
                gt.log_event(sc, run_id, "port_scan", "R2", IP_ATTACKER, IP_TARGET, atk_t, et)
            elif rule == "R3":
                pk, et = build_udp_volume_stream(IP_ATTACKER, IP_TARGET, atk_t, rate_mbps=8.0, duration_sec=6.0)
                all_pkts.extend(pk)
                gt.log_event(sc, run_id, "volume_spike", "R3", IP_ATTACKER, IP_TARGET, atk_t, et)
    else:
        raise ValueError(f"Unsupported synthetic scenario: {scenario}")

    all_pkts.sort(key=lambda p: float(p.time))
    out_pcap = Path(pcap_path)
    out_pcap.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out_pcap), all_pkts)
    return out_pcap
