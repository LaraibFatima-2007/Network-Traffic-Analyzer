"""Unit tests for evaluator tshark parser and explainability audit (O1, O5)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from analyzer.main import AnalyzerPipeline
from experiments.evaluator import audit_explainability, parse_tshark_conversations
from experiments.pcap_synth import synthesize_scenario_pcap


def test_parse_tshark_conversations_handles_bytes_and_kb_units(tmp_path: Path) -> None:
    sample_stdout = """
================================================================================
UDP Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.168.56.110:52010       <-> 192.168.56.120:5201              0 0 bytes      4162 6001 kB      4162 6001 kB      10.000000000         6.0000
192.168.56.111:40006       <-> 192.168.56.120:53                1 106 bytes       1 75 bytes        2 181 bytes     4.632905000         0.0020
================================================================================
"""

    class _FakeProc:
        stdout = sample_stdout

    with patch("experiments.evaluator.find_tshark", return_value="tshark"), patch(
        "experiments.evaluator.subprocess.run", return_value=_FakeProc()
    ):
        convs = parse_tshark_conversations(tmp_path / "dummy.pcap", proto="udp")

    assert convs["192.168.56.110:52010-192.168.56.120:5201-17"] == (4162, 6_001_000)
    assert convs["192.168.56.111:40006-192.168.56.120:53-17"] == (2, 181)


def test_explainability_audit_passes_100_pct(tmp_path: Path, base_config: dict[str, Any]) -> None:
    pcap_p = tmp_path / "s3.pcap"
    gt_p = tmp_path / "s3.jsonl"
    db_p = tmp_path / "audit.db"
    synthesize_scenario_pcap("S3", 1, pcap_p, gt_p, duration_sec=20.0)

    pipe = AnalyzerPipeline(base_config, db_path=db_p)
    try:
        pipe.run_pcap(pcap_p)
    finally:
        pipe.close()

    audit = audit_explainability(db_p)
    assert audit["total_alerts"] >= 1
    assert audit["pass_pct"] == 100.0
