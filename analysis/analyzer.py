"""Analysis: thêm phân loại, severity và MITRE vào từng incident.

Đọc correlation/incidents.json, thêm khoá "analysis" cho mỗi incident rồi ghi lại cùng
file (atomic). Chạy lại nhiều lần cho cùng kết quả (ghi đè "analysis" cũ).
"""
from __future__ import annotations

import logging
from collections import Counter
from typing import TYPE_CHECKING

from .classifier import classify
from .mitre import mitre_for
from .severity import score_incident

if TYPE_CHECKING:
    from models import CaptureInfo
    from storage.file_manager import FileManager

log = logging.getLogger(__name__)


def analyze_incident(incident: dict) -> dict:
    cls = classify(incident)
    attack = cls.attack_type
    return {
        "attack_type": attack.id if attack else None,
        "attack_name": attack.name if attack else None,
        "family": attack.family if attack else None,
        "classified_by": cls.method,        # signature | protocol_port | none
        "confidence": cls.confidence,       # high | medium | low | none
        "severity": score_incident(incident, attack.id if attack else None),
        "mitre": mitre_for(attack.id if attack else None),
    }


def analyze_capture(capture: "CaptureInfo", files: "FileManager") -> dict:
    """Bổ sung "analysis" vào correlation/incidents.json của capture.
    Trả về stats (`status`: done | skipped)."""
    path = files.incidents_file(capture)
    data = files.read_json(path)
    if data is None:
        return {"status": "skipped", "reason": "không có incidents.json"}

    by_severity: Counter = Counter()
    by_attack: Counter = Counter()
    for inc in data.get("incidents", []):
        inc["analysis"] = analyze_incident(inc)
        by_severity[inc["analysis"]["severity"]["level"]] += 1
        by_attack[inc["analysis"]["attack_type"] or "unclassified"] += 1

    summary = {"by_severity": dict(by_severity), "by_attack_type": dict(by_attack)}
    data["analysis_summary"] = summary
    files.write_json(path, data)
    return {"status": "done", **summary}