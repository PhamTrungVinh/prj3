"""Bước 1 của correlation: gom alert thành nhóm.

Hai alert thuộc cùng một nhóm khi cùng key (attacker, victim, kind) và cách nhau không
quá `gap` giây (cửa sổ theo khoảng nghỉ: nghỉ lâu hơn thì mở nhóm mới). Cách này không
cắt đôi một cuộc tấn công liên tục ở ranh giới cửa sổ cố định.

Quy ước attacker/victim (heuristic): attacker là phía khởi tạo kết nối (client).
  - dir = C2S hoặc không có: attacker = src, victim = dst
  - dir = S2C             : attacker = dst, victim = src   (gói đi từ server về client)
Với các lớp tấn công mà client là máy bị nhiễm (vd. malware-cnc) thì quy ước này đảo
vai trò; hãy kiểm chứng trên dữ liệu thật.
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Optional

log = logging.getLogger(__name__)

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

FAMILY_BY_SID_PREFIX = {11: "smb", 12: "ssh", 13: "ftp", 14: "http",
                        15: "icmp", 16: "udp", 17: "tcp_pshack"}

def family_of(gid: int, sid: int) -> str:
    """Rule tự viết (gid 1) -> họ theo tiền tố sid; rule khác -> chuỗi rỗng."""
    return FAMILY_BY_SID_PREFIX.get(sid // 100000, "") if gid == 1 else ""  

def parse_event_time(value: str) -> tuple[float, bool]:
    """ISO 8601 -> (epoch giây, có_timezone).

    event_time có offset (+00:00) là lấy từ field `seconds` của Snort (đáng tin).
    Không có offset (suy từ timestamp không năm) thì tạm coi là UTC và trả về False."""
    dt = datetime.fromisoformat(value)
    aware = dt.tzinfo is not None
    if not aware:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp(), aware


def epoch_to_iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec="microseconds")


@dataclass
class Alert:
    """Bản rút gọn của NormalizedEvent, chỉ giữ những gì correlation cần."""
    event_id: str
    t: float
    attacker: str
    victim: str
    family: str
    kind: str                       # category.id, nếu không có thì "gid:sid"
    victim_port: Optional[int]
    protocol: str
    signature: str
    priority: Optional[int]
    severity: Optional[str]
    category_name: Optional[str]
    time_reliable: bool

    @classmethod
    def from_event(cls, ev: dict) -> "Alert":
        """Ném KeyError/ValueError/TypeError nếu event thiếu trường cần thiết."""
        net, det = ev["network"], ev["detection"]
        if not isinstance(net, dict) or not isinstance(det, dict):
            raise ValueError("network và detection phải là object")
        src, dst = net["source"], net["destination"]
        if not isinstance(src, dict) or not isinstance(dst, dict):
            raise ValueError("network.source và network.destination phải là object")
        if net.get("direction") == "S2C":
            attacker, victim, victim_port = dst["ip"], src["ip"], src.get("port")
        else:
            attacker, victim, victim_port = src["ip"], dst["ip"], dst.get("port")
        if not attacker or not victim:
            raise ValueError("thiếu IP nguồn/đích")

        category = det.get("category") or {}
        rule = det.get("rule") or {}
        if not isinstance(category, dict) or not isinstance(rule, dict):
            raise ValueError("detection.category và detection.rule phải là object")
        if category.get("id"):
            kind = category["id"]
        elif rule:
            kind = f"{rule['gid']}:{rule['sid']}"
        else:
            kind = "unknown"

        family = family_of(rule["gid"], rule["sid"]) if rule else ""

        t, reliable = parse_event_time(ev["event_time"])
        return cls(
            event_id=ev["event_id"], t=t, attacker=attacker, victim=victim, kind=kind,
            victim_port=victim_port, protocol=net.get("protocol") or "",
            signature=det.get("signature") or kind,
            priority=det.get("priority"), severity=det.get("severity"),
            category_name=category.get("name"), time_reliable=reliable,
            family=family,
        )


@dataclass
class AlertGroup:
    attacker: str
    victim: str
    kind: str
    start: float
    end: float
    count: int = 0
    evidence: list[str] = field(default_factory=list)   # event_id mẫu (đầu nhóm)
    evidence_truncated: bool = False
    signatures: Counter = field(default_factory=Counter)
    victim_ports: set[int] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    priority_min: Optional[int] = None
    severity: Optional[str] = None
    category_name: Optional[str] = None
    time_reliable: bool = True
    family: str = ""

    def add(self, a: Alert, max_evidence: int) -> None:
        self.count += 1
        self.end = max(self.end, a.t)
        if len(self.evidence) < max_evidence:
            self.evidence.append(a.event_id)
        else:
            self.evidence_truncated = True
        self.signatures[a.signature] += 1
        if a.victim_port is not None:
            self.victim_ports.add(a.victim_port)
        if a.protocol:
            self.protocols.add(a.protocol)
        if a.priority is not None and (self.priority_min is None or a.priority < self.priority_min):
            self.priority_min = a.priority
        if a.severity and SEVERITY_RANK.get(a.severity, 0) >= SEVERITY_RANK.get(self.severity or "", -1):
            self.severity = a.severity
        self.category_name = self.category_name or a.category_name
        self.time_reliable = self.time_reliable and a.time_reliable


def group_alerts(alerts: Iterable[Alert], gap: float = 60.0,
                 max_evidence: int = 50) -> list[AlertGroup]:
    """Gom alert thành nhóm. Đầu vào không cần sắp xếp (Snort không đảm bảo thứ tự
    thời gian tuyệt đối); hàm tự sắp theo (thời gian, event_id) để kết quả ổn định."""
    ordered = sorted(alerts, key=lambda a: (a.t, a.event_id))
    open_groups: dict[tuple[str, str, str], AlertGroup] = {}
    groups: list[AlertGroup] = []

    for a in ordered:
        key = (a.attacker, a.victim, a.kind, a.family)
        g = open_groups.get(key)
        if g is not None and a.t - g.end > gap:
            groups.append(g)
            g = None
        if g is None:
            g = AlertGroup(a.attacker, a.victim, a.kind, start=a.t, end=a.t, family=a.family)
            open_groups[key] = g
        g.add(a, max_evidence)

    groups.extend(open_groups.values())
    groups.sort(key=lambda g: (g.start, g.end, g.attacker, g.victim, g.kind, g.family))
    return groups
