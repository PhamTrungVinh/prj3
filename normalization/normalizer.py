"""Normalizer: dict thô của Snort -> NormalizedEvent (schema.py)."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Iterator, Optional, Tuple, Union

from .parsers.snort_parser import RawRecord, SnortAlertParser
from .rule_catalog import (RuleCatalog, build_catalog, severity_from_priority)
from .schema import (Category, Detection, Endpoint, Metadata, Network, NormalizedEvent,
                     Packet, Rule, SchemaError)

if TYPE_CHECKING:  # chỉ để gợi ý kiểu, tránh import vòng
    from detection.base import DetectionResult
    from models import CaptureInfo
    from storage.file_manager import FileManager

log = logging.getLogger(__name__)

# Bắt buộc phải có; địa chỉ nguồn/đích kiểm tra riêng (src_addr hoặc src_ap, ...)
REQUIRED = ("timestamp", "proto", "rule")

_FRAC_RE = re.compile(r"\.(\d{1,6})$")


def split_addr_port(ap: str) -> Tuple[str, Optional[int]]:
    """'1.2.3.4:22' -> ('1.2.3.4', 22); '1.2.3.4' -> ('1.2.3.4', None);
    hỗ trợ IPv6: '[::1]:80', '::1' (không có port).

    Lưu ý: IPv6 KHÔNG có ngoặc vuông ('2001:db8::1:80') không phân biệt được port,
    nên normalizer ưu tiên các field src_addr/src_port/dst_addr/dst_port."""
    if not isinstance(ap, str):
        raise ValueError("địa chỉ endpoint phải là chuỗi")
    ap = ap.strip()
    if ap.startswith("["):                       # [v6]:port
        host, _, rest = ap[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else None
    try:                                         # cả chuỗi là 1 IP (v4/v6) -> không port
        ipaddress.ip_address(ap)
        return ap, None
    except ValueError:
        pass
    host, sep, port = ap.rpartition(":")
    if not sep:
        return ap, None
    return host, int(port)


class SnortNormalizer:
    """
    capture_id  : gắn vào metadata.capture_id và làm tiền tố event_id
                  (event_id = "<capture_id>:<seq>" nên không trùng giữa các capture).
    year, day_first : CHỈ dùng khi log không có field `seconds` (fallback).
                  day_first=True  -> 'DD/MM-HH:MM:SS.ffffff'
                  day_first=False -> 'MM/DD-...'
    catalog     : RuleCatalog để thêm signature/category/priority/severity (tuỳ chọn).
    dataset, label, file_hash, source_file : đưa vào metadata (thường lấy từ CaptureInfo).
    """

    def __init__(self, year: int = 2026, capture_id: str = "capture_001",
                 day_first: bool = True, start_seq: int = 1,
                 catalog: Optional[RuleCatalog] = None,
                 dataset: Optional[str] = None, label: Optional[str] = None,
                 file_hash: Optional[str] = None,
                 source_file: Optional[str] = None) -> None:
        self.catalog = catalog
        self._warned = set()
        self._warned_time = False
        self.year = year
        self.capture_id = capture_id
        self.day_first = day_first
        self._seq = start_seq
        self.dataset = dataset
        self.label = label
        self.file_hash = file_hash
        self.source_file = source_file

    # ---- helpers -----------------------------------------------------
    def _parse_time(self, raw: dict) -> Tuple[str, str]:
        """Trả về (event_time ISO, nguồn thời gian: 'epoch' | 'timestamp_text')."""
        ts = str(raw["timestamp"])

        # Ưu tiên `seconds` (epoch): có đủ năm, là UTC. Microsecond lấy từ timestamp text.
        seconds = raw.get("seconds")
        if seconds is not None:
            try:
                dt = datetime.fromtimestamp(int(float(seconds)), tz=timezone.utc)
            except (ValueError, TypeError, OverflowError, OSError) as e:
                raise SchemaError(f"seconds sai định dạng: {seconds!r}") from e
            m = _FRAC_RE.search(ts)
            usec = int(m.group(1).ljust(6, "0")) if m else 0
            return dt.replace(microsecond=usec).isoformat(timespec="microseconds"), "epoch"

        # Fallback: timestamp text không có năm -> dùng năm giả định
        if not self._warned_time:
            self._warned_time = True
            log.warning("log không có field `seconds`: event_time dùng năm giả định %d "
                        "và không có timezone (thêm 'seconds' vào alert_json fields)",
                        self.year)
        try:
            date_part, time_part = ts.split("-", 1)
            a, b = date_part.split("/")
            day, month = (int(a), int(b)) if self.day_first else (int(b), int(a))
            t = datetime.strptime(time_part, "%H:%M:%S.%f")
            iso = datetime(self.year, month, day, t.hour, t.minute,
                           t.second, t.microsecond).isoformat(timespec="microseconds")
            return iso, "timestamp_text"
        except (ValueError, AttributeError) as e:
            raise SchemaError(f"timestamp sai định dạng: {ts!r}") from e

    @staticmethod
    def _endpoint(raw: dict, side: str, proto: str) -> Endpoint:
        """Ưu tiên <side>_addr/<side>_port (không mơ hồ); fallback <side>_ap."""
        addr = raw.get(f"{side}_addr")
        if addr:
            port = raw.get(f"{side}_port")
            if port in (None, "") or proto.startswith("ICMP"):
                return Endpoint(str(addr), None)
            try:
                return Endpoint(str(addr), int(port))
            except (TypeError, ValueError) as e:
                raise SchemaError(f"{side}_port sai định dạng: {port!r}") from e
        try:
            ip, port = split_addr_port(raw[f"{side}_ap"])
        except (ValueError, TypeError, AttributeError) as e:
            raise SchemaError(f"{side}_ap sai định dạng: {e}") from e
        return Endpoint(ip, port)

    @staticmethod
    def _parse_rule(rule: str) -> Rule:
        try:
            gid, sid, rev = (int(x) for x in rule.split(":"))
            return Rule(gid, sid, rev)
        except (ValueError, AttributeError) as e:
            raise SchemaError(f"rule sai định dạng (cần gid:sid:rev): {rule!r}") from e

    def _enrich(self, det: Detection, raw: dict) -> None:
        # 1) từ catalog (.rules)
        if self.catalog:
            r = det.rule
            key = (r.gid, r.sid, r.rev)
            info = self.catalog.lookup(*key)
            if info is None:
                if key not in self._warned:               # chỉ cảnh báo 1 lần / rule
                    self._warned.add(key)
                    log.warning("rule %d:%d:%d không có trong catalog", *key)
            else:
                if info.rev != r.rev and key not in self._warned:
                    self._warned.add(key)
                    log.warning("rule %d:%d: log rev %d nhưng catalog có rev %d -> dùng rev %d",
                                r.gid, r.sid, r.rev, info.rev, info.rev)
                det.signature = info.msg
                if info.classtype:
                    det.category = Category(info.classtype,
                                            self.catalog.category_name(info.classtype))
                det.priority = info.priority
                det.severity = self.catalog.severity(info)

        # 2) fallback từ chính log (nếu alert_json có bật field msg/priority)
        if det.signature is None and raw.get("msg"):
            det.signature = str(raw["msg"])
        if det.priority is None and str(raw.get("priority", "")).isdigit():
            det.priority = int(raw["priority"])
            det.severity = severity_from_priority(det.priority)

    def _next_id(self) -> str:
        eid = f"{self.capture_id}:{self._seq:06d}"
        self._seq += 1
        return eid

    # ---- API chính ---------------------------------------------------
    def normalize(self, raw: dict) -> NormalizedEvent:
        missing = [k for k in REQUIRED if k not in raw]
        for side in ("src", "dst"):
            if f"{side}_addr" not in raw and f"{side}_ap" not in raw:
                missing.append(f"{side}_addr|{side}_ap")
        if missing:
            raise SchemaError(f"thiếu trường: {missing}")

        proto = str(raw["proto"]).upper()
        source = self._endpoint(raw, "src", proto)
        destination = self._endpoint(raw, "dst", proto)
        event_time, time_source = self._parse_time(raw)

        detection = Detection(rule=self._parse_rule(raw["rule"]),
                              action=raw.get("action"))
        self._enrich(detection, raw)

        return NormalizedEvent(
            event_id=self._next_id(),
            event_time=event_time,
            network=Network(
                protocol=proto,
                source=source,
                destination=destination,
                direction=raw.get("dir"),
            ),
            packet=Packet(
                number=raw.get("pkt_num"),
                length=raw.get("pkt_len"),
                generator=raw.get("pkt_gen"),
            ),
            detection=detection,
            metadata=Metadata(capture_id=self.capture_id,
                              timestamp_raw=str(raw["timestamp"]),
                              source_file=self.source_file,
                              file_hash=self.file_hash,
                              dataset=self.dataset,
                              label=self.label,
                              time_source=time_source),
        )

    def normalize_records(self, records: Iterable[RawRecord]) -> Iterator[NormalizedEvent]:
        for rec in records:
            try:
                yield self.normalize(rec.data)
            except SchemaError as e:
                log.warning("line %d: %s", rec.line_no, e)


# ----------------------------------------------------------------------
# Ghi NDJSON
# ----------------------------------------------------------------------
def _write_ndjson(norm: SnortNormalizer, parser: SnortAlertParser,
                  src: Optional[Union[str, Path]], dst: Union[str, Path]) -> dict:
    """Ghi atomic (file tạm rồi os.replace). src=None -> file events rỗng
    (trường hợp Snort không sinh alert nào)."""
    dst = Path(dst)
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    n = 0
    try:
        with open(tmp, "w", encoding="utf-8") as out:
            if src is not None:
                for ev in norm.normalize_records(parser.parse_file(src)):
                    out.write(json.dumps(ev.to_dict(), ensure_ascii=False) + "\n")
                    n += 1
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return {"lines": parser.total_lines, "parsed": parser.parsed,
            "parse_failed": parser.failed, "normalized": n,
            "dropped": parser.parsed - n}


def normalize_file(src: Optional[Union[str, Path]], dst: Union[str, Path],
                   catalog: Optional[RuleCatalog] = None,
                   rules_path=None,
                   classification_path: Optional[Union[str, Path]] = None,
                   **kwargs) -> dict:
    """Đọc log Snort `src`, ghi NDJSON chuẩn hóa vào `dst`. Trả về thống kê.

    catalog     : RuleCatalog dựng sẵn (nên dùng khi xử lý nhiều file).
    rules_path  : file/thư mục/danh sách .rules (chỉ dùng khi chưa có catalog;
                  nạp lại mỗi lần gọi nên không nên dùng cho hàng loạt).
    src=None    : coi như không có alert -> ghi file rỗng."""
    if catalog is None and rules_path:
        catalog = build_catalog(rules_path, classification_path)
    norm = SnortNormalizer(catalog=catalog, **kwargs)
    return _write_ndjson(norm, SnortAlertParser(), src, dst)


# ----------------------------------------------------------------------
# Nối với pipeline
# ----------------------------------------------------------------------
def normalize_capture(capture: "CaptureInfo", detection: "DetectionResult",
                      files: "FileManager", catalog: Optional[RuleCatalog] = None,
                      **norm_kwargs) -> dict:
    """Chuẩn hóa kết quả Snort của 1 capture.

    Ghi:  output/<capture_id>/normalized/events.ndjson
          output/<capture_id>/normalized/stats.json
    Trả về stats (có `events_file`, `status`: done | skipped).

    - detection thất bại      -> status "skipped", không có events_file.
    - không có alert (None)   -> status "done", events_file rỗng.
    norm_kwargs: year, day_first (chỉ dùng khi log không có `seconds`)."""
    out_dir = files.normalized_dir(capture)
    events_file = out_dir / "events.ndjson"
    stats_file = out_dir / "stats.json"
    base = {"capture_id": capture.capture_id, "detector": detection.detector}

    if not detection.ok:
        events_file.unlink(missing_ok=True)   # tránh để sót kết quả của lần chạy cũ
        stats = {**base, "status": "skipped", "reason": detection.error,
                 "events_file": None}
        files.write_json(stats_file, stats)
        return stats

    norm = SnortNormalizer(
        capture_id=capture.capture_id,
        dataset=capture.dataset,
        label=capture.label,
        file_hash=capture.file_hash,
        source_file=capture.relative_path,
        catalog=catalog,
        **norm_kwargs,
    )
    counts = _write_ndjson(norm, SnortAlertParser(), detection.output_file, events_file)
    stats = {**base, "status": "done", "events_file": str(events_file), **counts}
    files.write_json(stats_file, stats)
    return stats
