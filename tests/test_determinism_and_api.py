"""Integration tests for Check C4 (determinism), Flask REST API (F11), E2, and E3."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from scapy.utils import rdpcap  # type: ignore[import-untyped]

from analyzer.config_loader import save_config
from analyzer.db import get_connection
from analyzer.main import AnalyzerPipeline
from dashboard.app import create_app
from experiments.pcap_synth import synthesize_scenario_pcap


def test_determinism_three_replays_identical_alerts(tmp_path: Path, base_config: dict[str, Any]) -> None:
    pcap_p = tmp_path / "s4a.pcap"
    gt_p = tmp_path / "s4a.jsonl"
    synthesize_scenario_pcap("S4A", 1, pcap_p, gt_p, duration_sec=30.0)

    cfg = copy.deepcopy(base_config)
    cfg["rules"]["e1"]["enabled"] = False

    signatures: list[list[tuple[Any, ...]]] = []
    for run_idx in range(3):
        db_p = tmp_path / f"run_{run_idx}.db"
        pipe = AnalyzerPipeline(cfg, db_path=db_p)
        try:
            pipe.run_pcap(pcap_p)
        finally:
            pipe.close()

        conn = get_connection(db_p, read_only=True)
        rows = conn.execute(
            "SELECT rule_id, severity, src_ip, dst_ip, observed_value, trigger_pkt_ts, evidence_count FROM alerts ORDER BY id"
        ).fetchall()
        conn.close()
        signatures.append([tuple(r) for r in rows])

    assert len(signatures[0]) >= 1
    assert signatures[0] == signatures[1] == signatures[2]


def test_flask_api_endpoints_export_and_config_tuning(tmp_path: Path, base_config: dict[str, Any]) -> None:
    cfg_path = tmp_path / "config.yaml"
    db_path = tmp_path / "api_test.db"
    cfg = copy.deepcopy(base_config)
    cfg["storage"]["db_path"] = str(db_path)
    save_config(cfg, cfg_path)

    pcap_p = tmp_path / "s3.pcap"
    gt_p = tmp_path / "s3.jsonl"
    synthesize_scenario_pcap("S3", 1, pcap_p, gt_p, duration_sec=25.0)

    pipe = AnalyzerPipeline(cfg, db_path=db_path, config_path=cfg_path)
    try:
        pipe.run_pcap(pcap_p)
    finally:
        pipe.close()

    app = create_app(config_path=cfg_path, db_path=db_path)
    client = app.test_client()

    # Dashboard HTML
    resp_idx = client.get("/")
    assert resp_idx.status_code == 200
    assert b"Network Traffic Analyzer" in resp_idx.data

    # Summary & Flows & Timeseries
    summary = client.get("/api/summary").get_json()
    assert summary["total_flows"] > 0
    assert summary["total_alerts"] >= 1

    flows = client.get("/api/flows?limit=10").get_json()
    assert len(flows["flows"]) > 0

    ts_data = client.get("/api/timeseries?seconds=60").get_json()
    assert len(ts_data["packets_per_sec"]) > 0

    # Alerts + Detail + E2 .pcap export
    alerts = client.get("/api/alerts").get_json()["alerts"]
    assert len(alerts) >= 1
    aid = alerts[0]["id"]

    detail = client.get(f"/api/alerts/{aid}").get_json()
    assert detail["alert"]["id"] == aid
    assert 1 <= len(detail["evidence"]) <= 50

    pcap_resp = client.get(f"/api/alerts/{aid}/export.pcap")
    assert pcap_resp.status_code == 200
    exported_file = tmp_path / "api_export.pcap"
    exported_file.write_bytes(pcap_resp.data)
    assert len(rdpcap(str(exported_file))) == len(detail["evidence"])

    # E3 live threshold update & validation
    bad_put = client.put("/api/config", json={"r1_n": 0})
    assert bad_put.status_code == 400

    good_put = client.put("/api/config", json={"r1_n": 25, "r3_b_kbps": 750})
    assert good_put.status_code == 200
    assert good_put.get_json()["rules"]["r1"]["n_flows"] == 25
    assert good_put.get_json()["rules"]["r3"]["b_kbps"] == 750.0

    reset_post = client.post("/api/config/reset")
    assert reset_post.status_code == 200
    assert reset_post.get_json()["rules"]["r1"]["n_flows"] == 20
