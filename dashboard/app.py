"""Flask REST API and local dashboard server (F11, E2, E3)."""

from __future__ import annotations

import argparse
import copy
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from analyzer.config_loader import DEFAULT_CONFIG, load_config, save_config
from analyzer.db import SCHEMA_SQL, get_connection
from analyzer.evidence import build_pcap_bytes


def _ensure_db_initialized(db_path: Path) -> None:
    """Create schema if dashboard starts before analyzer creates the DB file."""
    if not db_path.exists():
        conn = get_connection(db_path, read_only=False)
        try:
            conn.executescript(SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()


def _format_hex_ascii(raw: bytes) -> tuple[str, str]:
    hex_str = " ".join(f"{b:02x}" for b in raw[:48])
    ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[:48])
    return hex_str, ascii_str


def create_app(
    config_path: str | Path = "config.yaml",
    db_path: str | Path | None = None,
) -> Flask:
    """Create configured Flask application for the analyzer dashboard."""
    cfg_path = Path(config_path)
    cfg = load_config(cfg_path)
    resolved_db = Path(db_path) if db_path else Path(cfg.get("storage", {}).get("db_path", "data/analyzer.db"))
    _ensure_db_initialized(resolved_db)

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["ANALYZER_CONFIG_PATH"] = str(cfg_path)
    app.config["ANALYZER_DB_PATH"] = str(resolved_db)

    def _query_db(sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        conn = get_connection(app.config["ANALYZER_DB_PATH"], read_only=False)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    @app.get("/")
    def index() -> str:
        cur_cfg = load_config(app.config["ANALYZER_CONFIG_PATH"])
        poll_ms = int(cur_cfg.get("dashboard", {}).get("poll_interval_ms", 2000))
        return render_template("index.html", poll_interval_ms=poll_ms)

    @app.get("/api/summary")
    def api_summary() -> Response:
        flow_stats = _query_db(
            """
            SELECT
                COUNT(*) AS total_flows,
                SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS active_flows,
                COALESCE(SUM(total_packets), 0) AS total_packets,
                COALESCE(SUM(total_bytes), 0) AS total_bytes
            FROM flows
            """
        )[0]

        proto_rows = _query_db(
            """
            SELECT
                COALESCE(SUM(pkts_tcp), 0) AS TCP,
                COALESCE(SUM(pkts_udp), 0) AS UDP,
                COALESCE(SUM(pkts_icmp), 0) AS ICMP,
                COALESCE(SUM(pkts_dns), 0) AS DNS,
                COALESCE(SUM(pkts_http), 0) AS HTTP,
                COALESCE(SUM(pkts_other), 0) AS other
            FROM traffic_timeseries
            """
        )[0]

        alert_count = _query_db("SELECT COUNT(*) AS cnt FROM alerts")[0]["cnt"]
        latest_ts_rows = _query_db(
            "SELECT * FROM traffic_timeseries ORDER BY ts_sec DESC LIMIT 1"
        )
        latest_ev_rows = _query_db(
            "SELECT event_type, ts FROM analyzer_events ORDER BY id DESC LIMIT 1"
        )

        current_pps = 0
        current_mbps = 0.0
        capture_loss_pct = 0.0
        queue_dropped = 0
        cpu_pct = 0.0
        mem_mb = 0.0

        if latest_ts_rows:
            lt = latest_ts_rows[0]
            current_pps = int(lt["packets_total"])
            current_mbps = round((int(lt["bytes_total"]) * 8.0) / 1_000_000.0, 3)
            seen = int(lt["iface_seen"])
            dropped = int(lt["iface_dropped"]) + int(lt["queue_dropped"])
            queue_dropped = int(lt["queue_dropped"])
            if seen > 0:
                capture_loss_pct = round(min(100.0, (dropped / float(seen)) * 100.0), 3)
            cpu_pct = float(lt["cpu_pct"])
            mem_mb = float(lt["mem_mb"])

        analyzer_status = "IDLE"
        if latest_ev_rows:
            ev_type = latest_ev_rows[0]["event_type"]
            if ev_type in ("STARTUP", "FIRST_PACKET", "CONFIG_RELOAD"):
                analyzer_status = "RUNNING"
            elif ev_type == "SHUTDOWN":
                analyzer_status = "STOPPED"

        return jsonify(
            {
                "total_flows": int(flow_stats["total_flows"]),
                "active_flows": int(flow_stats["active_flows"] or 0),
                "total_packets": int(flow_stats["total_packets"]),
                "total_bytes": int(flow_stats["total_bytes"]),
                "total_alerts": int(alert_count),
                "current_pps": current_pps,
                "current_mbps": current_mbps,
                "capture_loss_pct": capture_loss_pct,
                "queue_dropped": queue_dropped,
                "cpu_pct": cpu_pct,
                "mem_mb": mem_mb,
                "analyzer_status": analyzer_status,
                "protocol_counts": {
                    "TCP": int(proto_rows["TCP"]),
                    "UDP": int(proto_rows["UDP"]),
                    "ICMP": int(proto_rows["ICMP"]),
                    "DNS": int(proto_rows["DNS"]),
                    "HTTP": int(proto_rows["HTTP"]),
                    "other": int(proto_rows["other"]),
                },
            }
        )

    @app.get("/api/flows")
    def api_flows() -> Response:
        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        protocol = request.args.get("protocol", default="ALL")
        status = request.args.get("status", default="ALL")
        sort_col = request.args.get("sort", default="total_bytes")
        allowed_sorts = {"total_bytes", "total_packets", "last_seen", "avg_rate_bps", "duration"}
        if sort_col not in allowed_sorts:
            sort_col = "total_bytes"

        clauses: list[str] = []
        params: list[Any] = []
        if protocol and protocol != "ALL":
            clauses.append("protocol = ?")
            params.append(protocol)
        if status and status != "ALL":
            clauses.append("status = ?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = _query_db(
            f"SELECT * FROM flows {where_sql} ORDER BY {sort_col} DESC LIMIT ?",
            tuple(params) + (limit,),
        )
        total_row = _query_db(f"SELECT COUNT(*) AS cnt FROM flows {where_sql}", tuple(params))[0]
        return jsonify(
            {
                "total_count": int(total_row["cnt"]),
                "flows": [dict(r) for r in rows],
            }
        )

    @app.get("/api/timeseries")
    def api_timeseries() -> Response:
        seconds = min(600, max(10, request.args.get("seconds", default=120, type=int)))
        rows = _query_db(
            "SELECT * FROM traffic_timeseries ORDER BY ts_sec DESC LIMIT ?",
            (seconds,),
        )
        ordered = list(reversed(rows))
        return jsonify(
            {
                "ts_sec": [int(r["ts_sec"]) for r in ordered],
                "labels": [time.strftime("%H:%M:%S", time.localtime(int(r["ts_sec"]))) for r in ordered],
                "packets_per_sec": [int(r["packets_total"]) for r in ordered],
                "bytes_per_sec": [int(r["bytes_total"]) for r in ordered],
                "mbps": [round((int(r["bytes_total"]) * 8.0) / 1_000_000.0, 3) for r in ordered],
                "cpu_pct": [float(r["cpu_pct"]) for r in ordered],
            }
        )

    @app.get("/api/alerts")
    def api_alerts() -> Response:
        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        rule = request.args.get("rule", default="ALL")
        severity = request.args.get("severity", default="ALL")

        clauses: list[str] = []
        params: list[Any] = []
        if rule and rule != "ALL":
            clauses.append("rule_id = ?")
            params.append(rule)
        if severity and severity != "ALL":
            clauses.append("severity = ?")
            params.append(severity)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = _query_db(
            f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?",
            tuple(params) + (limit,),
        )
        return jsonify({"alerts": [dict(r) for r in rows]})

    @app.get("/api/alerts/<int:alert_id>")
    def api_alert_detail(alert_id: int) -> tuple[Response, int] | Response:
        alert_rows = _query_db("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if not alert_rows:
            return jsonify({"error": f"Alert {alert_id} not found"}), 404

        alert = dict(alert_rows[0])
        if alert.get("metadata_json"):
            try:
                alert["metadata"] = json.loads(alert["metadata_json"])
            except Exception:
                alert["metadata"] = {}

        ev_rows = _query_db(
            "SELECT * FROM evidence_packets WHERE alert_id = ? ORDER BY seq_idx ASC",
            (alert_id,),
        )
        evidence_out: list[dict[str, Any]] = []
        for r in ev_rows:
            raw = bytes(r["raw_bytes"])
            hex_p, asc_p = _format_hex_ascii(raw)
            evidence_out.append(
                {
                    "seq_idx": int(r["seq_idx"]),
                    "ts": float(r["ts"]),
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "src_port": int(r["src_port"]),
                    "dst_port": int(r["dst_port"]),
                    "proto_num": int(r["proto_num"]),
                    "protocol": r["protocol"],
                    "tcp_flags": r["tcp_flags"],
                    "wire_len": int(r["wire_len"]),
                    "cap_len": int(r["cap_len"]),
                    "hex_preview": hex_p,
                    "ascii_preview": asc_p,
                }
            )
        return jsonify({"alert": alert, "evidence": evidence_out})

    @app.get("/api/alerts/<int:alert_id>/export.pcap")
    def api_export_pcap(alert_id: int) -> tuple[Response, int] | Response:
        alert_rows = _query_db("SELECT id, rule_id FROM alerts WHERE id = ?", (alert_id,))
        if not alert_rows:
            return jsonify({"error": f"Alert {alert_id} not found"}), 404
        ev_rows = _query_db(
            "SELECT ts, wire_len, raw_bytes FROM evidence_packets WHERE alert_id = ? ORDER BY seq_idx ASC",
            (alert_id,),
        )
        pcap_data = build_pcap_bytes([dict(r) for r in ev_rows])
        rule_id = alert_rows[0]["rule_id"]
        filename = f"alert_{alert_id}_{rule_id}.pcap"
        return Response(
            pcap_data,
            mimetype="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/config")
    def api_get_config() -> Response:
        cur = load_config(app.config["ANALYZER_CONFIG_PATH"])
        return jsonify({"rules": cur["rules"], "timeouts": cur["timeouts"]})

    @app.put("/api/config")
    def api_put_config() -> tuple[Response, int] | Response:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON body"}), 400

        cur = load_config(app.config["ANALYZER_CONFIG_PATH"])
        rules = cur["rules"]

        try:
            if "cooldown_sec" in payload:
                val = float(payload["cooldown_sec"])
                if val < 0:
                    raise ValueError("cooldown_sec must be >= 0")
                rules["cooldown_sec"] = val

            if "r1_n" in payload:
                val = int(payload["r1_n"])
                if val < 1:
                    raise ValueError("r1_n must be >= 1")
                rules["r1"]["n_flows"] = val
            if "r1_window" in payload:
                val = float(payload["r1_window"])
                if val <= 0:
                    raise ValueError("r1_window must be > 0")
                rules["r1"]["window_sec"] = val

            if "r2_m" in payload:
                val = int(payload["r2_m"])
                if val < 1:
                    raise ValueError("r2_m must be >= 1")
                rules["r2"]["m_syns"] = val
            if "r2_p" in payload:
                val = int(payload["r2_p"])
                if val < 1:
                    raise ValueError("r2_p must be >= 1")
                rules["r2"]["p_ports"] = val
            if "r2_window" in payload:
                val = float(payload["r2_window"])
                if val <= 0:
                    raise ValueError("r2_window must be > 0")
                rules["r2"]["window_sec"] = val
            if "r2_ratio" in payload:
                val = float(payload["r2_ratio"])
                if not (0.0 < val <= 1.0):
                    raise ValueError("r2_ratio must be in (0, 1]")
                rules["r2"]["fail_ratio"] = val

            if "r3_b_kbps" in payload:
                val = float(payload["r3_b_kbps"])
                if val <= 0:
                    raise ValueError("r3_b_kbps must be > 0")
                rules["r3"]["b_kbps"] = val
            if "r3_window" in payload:
                val = float(payload["r3_window"])
                if val <= 0:
                    raise ValueError("r3_window must be > 0")
                rules["r3"]["window_sec"] = val

            if "e1_enabled" in payload:
                rules["e1"]["enabled"] = bool(payload["e1_enabled"])
            if "e1_k" in payload:
                val = float(payload["e1_k"])
                if val <= 0:
                    raise ValueError("e1_k must be > 0")
                rules["e1"]["k_std"] = val
            if "e1_min_floor_kbps" in payload:
                val = float(payload["e1_min_floor_kbps"])
                if val < 0:
                    raise ValueError("e1_min_floor_kbps must be >= 0")
                rules["e1"]["min_floor_kbps"] = val
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

        save_config(cur, app.config["ANALYZER_CONFIG_PATH"])
        return jsonify({"status": "updated", "rules": cur["rules"]})

    @app.post("/api/config/reset")
    def api_reset_config() -> Response:
        cur = load_config(app.config["ANALYZER_CONFIG_PATH"])
        cur["rules"] = copy.deepcopy(DEFAULT_CONFIG["rules"])
        cur["timeouts"] = copy.deepcopy(DEFAULT_CONFIG["timeouts"])
        save_config(cur, app.config["ANALYZER_CONFIG_PATH"])
        return jsonify({"status": "reset", "rules": cur["rules"], "timeouts": cur["timeouts"]})

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EE-347 Group 5 Analyzer Dashboard Server")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--db", default=None, help="Override SQLite database path")
    parser.add_argument("--host", default=None, help="Override Flask host")
    parser.add_argument("--port", type=int, default=None, help="Override Flask port")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    dash_cfg = cfg.get("dashboard", {})
    host = args.host or str(dash_cfg.get("host", "0.0.0.0"))
    port = args.port or int(dash_cfg.get("port", 5000))

    app = create_app(config_path=args.config, db_path=args.db)
    app.run(host=host, port=port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
