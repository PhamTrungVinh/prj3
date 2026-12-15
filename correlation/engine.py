"""Correlation engine: events.ndjson của một capture -> incidents.json.

    events -> Alert -> gom nhóm (time_window) -> ghép chuỗi (rules) -> Incident

Phạm vi: mỗi capture là một dòng thời gian riêng (chưa correlate chéo capture).
Bộ nhớ: giữ bản rút gọn (Alert) của mọi event trong một capture để sắp theo thời gian,
vì Snort không đảm bảo alert xuất ra đúng thứ tự thời gian.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Iterator, Optional, Sequence

from .incident_builder import Incident, build_incident
from .rules import DEFAULT_RULES, ChainRule, find_chains
from .time_window import Alert, group_alerts

if TYPE_CHECKING:
    from models import CaptureInfo
    from storage.file_manager import FileManager

log = logging.getLogger(__name__)


def iter_ndjson(path: Path) -> Iterator[dict]:
    with open(path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                log.warning("%s dòng %d: không phải JSON, bỏ qua", path.name, line_no)
                continue
            if isinstance(obj, dict):
                yield obj


class CorrelationEngine:
    def __init__(self, gap: float = 60.0,
                 rules: Sequence[ChainRule] = DEFAULT_RULES,
                 min_standalone_events: int = 1,
                 max_evidence: int = 50) -> None:
        """
        gap                   : khoảng nghỉ tối đa (giây) trong một nhóm.
        rules                 : rule nối chuỗi (thứ tự = độ ưu tiên).
        min_standalone_events : nhóm đơn lẻ có ít event hơn mức này thì không thành incident.
        max_evidence          : số event_id mẫu giữ trong mỗi incident.
        """
        self.gap = gap
        self.rules = tuple(rules)
        self.min_standalone_events = min_standalone_events
        self.max_evidence = max_evidence

    def correlate(self, events: Iterable[dict], capture_id: str
                  ) -> tuple[list[Incident], dict]:
        alerts: list[Alert] = []
        events_in = invalid = 0
        for ev in events:
            events_in += 1
            try:
                alerts.append(Alert.from_event(ev))
            except (KeyError, ValueError, TypeError) as e:
                invalid += 1
                log.warning("event %s không dùng được cho correlation: %s",
                            ev.get("event_id", "?"), e)

        groups = group_alerts(alerts, self.gap, self.max_evidence)
        chains, leftover = find_chains(groups, self.rules)

        incidents = [build_incident(capture_id, gs, rule.name, "chain", self.max_evidence)
                     for rule, gs in chains]
        incidents += [build_incident(capture_id, [g], g.kind, "single", self.max_evidence)
                      for g in leftover if g.count >= self.min_standalone_events]
        incidents.sort(key=lambda i: (i.start, i.incident_id))

        stats = {
            "events": events_in,
            "invalid_events": invalid,
            "groups": len(groups),
            "chains": len(chains),
            "incidents": len(incidents),
        }
        return incidents, stats


def correlate_capture(capture: "CaptureInfo", files: "FileManager",
                      engine: Optional[CorrelationEngine] = None) -> dict:
    """Đọc normalized/events.ndjson, ghi correlation/incidents.json. Trả về stats
    (`status`: done | skipped). Không có file events (normalization bị bỏ qua) -> skipped."""
    engine = engine or CorrelationEngine()
    events_file = files.normalized_dir(capture) / "events.ndjson"
    out_file = files.incidents_file(capture)

    if not events_file.exists():
        out_file.unlink(missing_ok=True)      # tránh để sót kết quả của lần chạy cũ
        return {"status": "skipped", "reason": "không có events.ndjson",
                "incidents": 0}

    incidents, stats = engine.correlate(iter_ndjson(events_file), capture.capture_id)
    files.write_json(out_file, {
        "capture_id": capture.capture_id,
        "gap_seconds": engine.gap,
        "rules": [r.name for r in engine.rules],
        "stats": stats,
        "incidents": [i.to_dict() for i in incidents],
    })
    return {"status": "done", "incidents_file": str(out_file), **stats}
