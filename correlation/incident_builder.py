"""Bước 3: dựng Incident từ một nhóm đơn lẻ hoặc một chuỗi các nhóm.

Incident chỉ giữ tham chiếu event_id làm bằng chứng (một phần đầu, xem
`evidence_truncated`), không sao chép event. Muốn xem đủ thì lọc events.ndjson theo
attacker/victim và khoảng thời gian của incident.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from .time_window import SEVERITY_RANK, AlertGroup, epoch_to_iso

MAX_PORTS = 50          # số port victim tối đa liệt kê trong incident
TOP_SIGNATURES = 5


@dataclass
class Incident:
    incident_id: str
    capture_id: str
    kind: str                       # "single" | "chain"
    name: str                       # category (single) hoặc tên rule (chain)
    start: str
    end: str
    attacker: str
    victims: list[str]
    stages: list[dict]
    protocols: list[str]
    event_count: int
    top_signatures: list[list]      # [[signature, số lần], ...]
    victim_ports: list[int]
    victim_port_count: int
    priority: Optional[int]         # nhỏ nhất = nghiêm trọng nhất
    severity: Optional[str]
    evidence: list[str]
    evidence_truncated: bool
    time_source: str                # "epoch" (UTC đáng tin) | "timestamp_text" (năm giả định)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def make_incident_id(capture_id: str, attacker: str, name: str,
                     victims: list[str], start: float, family: str="") -> str:
    """Ổn định: chạy lại cùng dữ liệu cho cùng ID."""
    raw = f"{capture_id}|{attacker}|{name}|{family}|{','.join(victims)}|{start:.6f}"
    return "inc_" + hashlib.sha1(raw.encode()).hexdigest()[:16]


def build_incident(capture_id: str, groups: list[AlertGroup], name: str,
                   kind: str, max_evidence: int = 50) -> Incident:
    if not groups:
        raise ValueError("build_incident cần ít nhất một nhóm")
    groups = sorted(groups, key=lambda g: (g.start, g.end))
    attacker = groups[0].attacker
    victims = sorted({g.victim for g in groups})
    start = min(g.start for g in groups)
    end = max(g.end for g in groups)
    protocols: set[str] = set()

    signatures: Counter = Counter()
    ports: set[int] = set()
    for g in groups:
        signatures.update(g.signatures)
        ports |= g.victim_ports
        protocols |= g.protocols

    priorities = [g.priority_min for g in groups if g.priority_min is not None]
    severities = [g.severity for g in groups if g.severity]

    evidence: list[str] = []
    truncated = any(g.evidence_truncated for g in groups)
    quota = max(1, max_evidence // len(groups))
    for g in groups:
        room = min(quota, max_evidence - len(evidence))
        evidence.extend(g.evidence[:room])
        if room < len(g.evidence) or g.evidence_truncated:
            truncated = True

    family = ",".join(sorted({g.family for g in groups if g.family}))

    return Incident(
        incident_id=make_incident_id(capture_id, attacker, name, victims, start, family),
        capture_id=capture_id,
        kind=kind,
        name=name,
        start=epoch_to_iso(start),
        end=epoch_to_iso(end),
        attacker=attacker,
        victims=victims,
        stages=[{
            "stage": g.kind,
            "category_name": g.category_name,
            "victim": g.victim,
            "start": epoch_to_iso(g.start),
            "end": epoch_to_iso(g.end),
            "event_count": g.count,
        } for g in groups],
        event_count=sum(g.count for g in groups),
        protocols=sorted(protocols),
        top_signatures=[[s, n] for s, n in signatures.most_common(TOP_SIGNATURES)],
        victim_ports=sorted(ports)[:MAX_PORTS],
        victim_port_count=len(ports),
        priority=min(priorities) if priorities else None,
        severity=max(severities, key=lambda s: SEVERITY_RANK.get(s, 0)) if severities else None,
        evidence=evidence,
        evidence_truncated=truncated,
        time_source="epoch" if all(g.time_reliable for g in groups) else "timestamp_text",
    )