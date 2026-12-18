# Network Traffic Analyzer with Explainable Alerts

**EE-347: Computer Networks (Fall 2026) — BSDS-3A, NUST SEECS**  
**Group 5:** Laiba Javed (`00000547499`) & Laraib Fatima (`00000542052`)

A lightweight, flow-based network traffic analyzer written in Python. It captures IPv4/Ethernet frames from a live interface (or replays `.pcap` files), aggregates bidirectional flows, passively tracks TCP connection states, classifies protocols (`TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, `other`), detects connection bursts (`R1`), failed-connection port scans (`R2`), traffic volume spikes (`R3`), and statistical anomalies (`E1`), and attaches up to 50 packet evidence records (first 96 bytes) with `.pcap` export (`E2`) and live threshold tuning (`E3`).

> **Rubric Compliance:** All flow aggregation, TCP state tracking, protocol classification, detection rules, evidence selection, and explanation formatting are **100% student-written Python**. Scapy is used solely for raw packet capture and header dissection; `tshark` is used only offline inside the evaluation harness as an independent flow-accuracy reference (`O1`).

---

## Project Structure

- `config.yaml` — Capture, timeout, rule thresholds (`R1`, `R2`, `R3`, `E1`), SQLite, and Flask settings.
- `analyzer/` — Core pipeline (`capture.py`, `parser.py`, `tcp_state.py`, `classifier.py`, `flow_aggregator.py`, `evidence.py`, `rules.py`, `db.py`, `main.py`).
- `dashboard/` — Flask REST API (`app.py`) and offline-bundled Bootstrap 5 + Chart.js SPA (`templates/index.html`, `static/`).
- `experiments/` — Ground-truth JSONL logger, `S1`–`S8` generators, offline `.pcap` synthesizer, `evaluator.py` (with `tshark` check), `plot_results.py` (`T1`–`T3`, `G1`–`G3`), and `run_scenario.py`.
- `tests/` — `pytest` unit and integration suite covering all 6 TCP state cases (`F4`), rules `R1`–`R3`/`E1`, ring buffer/WAL persistence, `.pcap` export, API endpoints, and replay determinism (`C4`).

---

## Setup & Installation

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Ubuntu 22.04 LTS VM Prerequisites (Live Lab)
```bash
sudo apt-get update
sudo apt-get install -y python3-venv tshark nmap hping3 iperf3 chrony iproute2
```
- Configure the Analyzer VM's host-only adapter (`192.168.56.0/24`) in **Promiscuous Mode: Allow All**.
- Synchronize clocks across Generator, Target, and Analyzer VMs using `chrony`.

---

## Running the System

### 1. Combined Launcher (Analyzer + Dashboard)
```bash
# Offline .pcap replay + web dashboard on http://127.0.0.1:5000
python run.py --pcap results/pcaps/S6_run1.pcap

# Live capture on eth0 + web dashboard (requires root / cap_net_raw on Linux)
sudo .venv/bin/python run.py --iface eth0
```

### 2. Separate Processes (Recommended for `S8a` Recovery Testing)
```bash
# Terminal 1: Analyzer
sudo .venv/bin/python -m analyzer.main --config config.yaml --live --iface eth0

# Terminal 2: Flask Dashboard
.venv/bin/python -m dashboard.app --config config.yaml
```

---

## Running Tests & Experiments

### Unit & Integration Tests
```bash
pytest -v
```

### Offline Experiment Suite (Generates `results/tables/T1..T3.csv` & `results/figures/G1..G3.png`)
```bash
python -m experiments.run_scenario --scenarios S1 S2 S3 S4A S4B S5 S6 --runs 2
```

### Known Limitations
- IPv4 over Ethernet only (IPv6, IP fragment reassembly, VLANs, and TLS payload decryption are excluded).
- Single-threaded Python analysis targets up to 1,000 packets/s on 2 vCPU / 2 GB RAM lab VMs.
- Slow scans spanning longer than `R2.window_sec` (e.g., `nmap -T2` in `S4b`) evade the 3-second sliding window.
