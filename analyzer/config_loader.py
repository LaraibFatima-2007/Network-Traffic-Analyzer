"""Configuration loader, validator, and atomic writer for config.yaml."""

from __future__ import annotations

import copy
import os
import tempfile
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "capture": {
        "interface": "eth0",
        "bpf_filter": "ip and (tcp or udp or icmp) and not port 5000",
        "promisc": True,
        "queue_maxsize": 4096,
    },
    "timeouts": {
        "tcp_idle_sec": 30.0,
        "udp_idle_sec": 15.0,
        "icmp_idle_sec": 15.0,
        "tcp_closed_grace_sec": 5.0,
        "active_timeout_sec": 60.0,
    },
    "rules": {
        "cooldown_sec": 10.0,
        "r1": {"n_flows": 20, "window_sec": 5.0},
        "r2": {
            "m_syns": 15,
            "p_ports": 10,
            "window_sec": 3.0,
            "fail_ratio": 0.80,
            "unanswered_timeout_sec": 3.0,
        },
        "r3": {"b_kbps": 500.0, "window_sec": 5.0},
        "e1": {
            "enabled": True,
            "k_std": 3.0,
            "long_window_sec": 60,
            "short_window_sec": 5,
            "warmup_sec": 30,
            "min_floor_kbps": 100.0,
            "min_conn_floor": 5,
        },
    },
    "storage": {
        "db_path": "data/analyzer.db",
        "batch_interval_ms": 200,
        "batch_size": 100,
    },
    "dashboard": {
        "host": "0.0.0.0",
        "port": 5000,
        "poll_interval_ms": 2000,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override values onto a copy of base."""
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def load_config(config_path: str | Path = "config.yaml") -> dict[str, Any]:
    """Load YAML configuration merged with defaults."""
    path = Path(config_path)
    if not path.exists():
        return copy.deepcopy(DEFAULT_CONFIG)
    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Expected mapping in {path}, got {type(raw).__name__}")
    return _deep_merge(DEFAULT_CONFIG, raw)


def save_config(config: dict[str, Any], config_path: str | Path = "config.yaml") -> None:
    """Atomically write configuration to YAML via temp-file + os.replace."""
    path = Path(config_path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".cfg_", suffix=".yaml", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump(config, fh, sort_keys=False, default_flow_style=False)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
