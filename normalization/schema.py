"""Schema chuẩn hóa (normalized event) cho log Snort.

Dùng dataclass thuần (không cần thư viện ngoài). Mọi object đều có to_dict()
để xuất ra JSON đúng cấu trúc schema.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

EVENT_SOURCE_SNORT = "snort"
EVENT_KIND_RULE_MATCH = "rule_match"


@dataclass
class Endpoint:
    ip: Optional[str]
    port: Optional[int] = None          # None với giao thức không có port (ICMP...)


@dataclass
class Network:
    protocol: str
    source: Endpoint
    destination: Endpoint
    direction: Optional[str] = None     # C2S / S2C


@dataclass
class Packet:
    number: Optional[int]
    length: Optional[int]
    generator: Optional[str]            # raw / stream_tcp / ...


@dataclass
class Rule:
    gid: int
    sid: int
    rev: int


@dataclass
class Category:
    id: str                             # classtype, vd. "attempted-admin"
    name: Optional[str] = None          # mô tả, vd. "Attempted Administrator Privilege Gain"


@dataclass
class Detection:
    rule: Rule
    action: Optional[str]
    engine: str = "snort"
    # Làm giàu từ file .rules (None nếu không tra được rule trong catalog)
    signature: Optional[str] = None     # msg của rule
    category: Optional[Category] = None # classtype
    priority: Optional[int] = None      # 1 = cao nhất
    severity: Optional[str] = None      # high / medium / low / informational


@dataclass
class Metadata:
    capture_id: Optional[str]
    timestamp_raw: str
    # Lấy từ CaptureInfo (None nếu không có)
    source_file: Optional[str] = None   # đường dẫn tương đối của PCAP
    file_hash: Optional[str] = None     # SHA-256 của PCAP
    dataset: Optional[str] = None
    label: Optional[str] = None
    # "epoch": event_time từ field `seconds` (UTC, đáng tin)
    # "timestamp_text": suy từ timestamp không năm (năm do người dùng cấp, chỉ là giả định)
    time_source: str = "timestamp_text"


@dataclass
class NormalizedEvent:
    event_id: str
    event_time: str                     # ISO 8601; có offset +00:00 nếu lấy từ `seconds`, naive nếu chỉ có timestamp text
    network: Network
    packet: Packet
    detection: Detection
    metadata: Metadata
    event_source: str = EVENT_SOURCE_SNORT
    event_kind: str = EVENT_KIND_RULE_MATCH

    def to_dict(self) -> dict:
        d = asdict(self)
        # Đưa các trường định danh lên đầu cho giống schema mẫu
        order = ["event_id", "event_time", "event_source", "event_kind",
                 "network", "packet", "detection", "metadata"]
        out = {k: d[k] for k in order}
        det = out["detection"]
        out["detection"] = {k: det[k] for k in (
            "engine", "rule", "signature", "category", "priority", "severity", "action")}
        return out


class SchemaError(ValueError):
    """Bản ghi thô thiếu trường bắt buộc hoặc sai định dạng."""
