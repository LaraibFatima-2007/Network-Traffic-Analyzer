"""JSON Lines ground-truth event logger and reader for experiment evaluation."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class GroundTruthEvent:
    """Labeled ground-truth event injected by a traffic generator."""

    scenario: str
    run_id: int
    event_id: str
    event_type: str
    expected_rule: str | None  # R1, R2, R3, E1_VOL, E1_CONN, or None for benign
    src_ip: str
    dst_ip: str
    start_ts: float
    end_ts: float
    params: dict[str, Any]


class GroundTruthLogger:
    """Appends GroundTruthEvents to a JSONL file."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0

    def log_event(
        self,
        scenario: str,
        run_id: int,
        event_type: str,
        expected_rule: str | None,
        src_ip: str,
        dst_ip: str,
        start_ts: float,
        end_ts: float,
        params: dict[str, Any] | None = None,
    ) -> GroundTruthEvent:
        self._seq += 1
        ev = GroundTruthEvent(
            scenario=scenario,
            run_id=run_id,
            event_id=f"{scenario}-R{run_id:02d}-{self._seq:04d}",
            event_type=event_type,
            expected_rule=expected_rule,
            src_ip=src_ip,
            dst_ip=dst_ip,
            start_ts=float(start_ts),
            end_ts=float(end_ts),
            params=params or {},
        )
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(ev)) + "\n")
        return ev


def load_ground_truth(log_path: str | Path) -> list[GroundTruthEvent]:
    """Load all GroundTruthEvents from a JSONL file."""
    path = Path(log_path)
    if not path.exists():
        return []
    events: list[GroundTruthEvent] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            events.append(GroundTruthEvent(**raw))
    return events


def now_ts() -> float:
    return time.time()
