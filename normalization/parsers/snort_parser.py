"""Parser: đọc file log Snort (alert_json, mỗi dòng một JSON object).

Chỉ làm một việc: biến file -> các dict thô. Không đổi tên trường, không ép kiểu
(việc đó của normalizer). Dòng hỏng được đếm/ghi lại thay vì làm sập pipeline.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Union

log = logging.getLogger(__name__)

# Dự phòng khi file bị bọc thêm (vd. dump {"stdout": "..."} hoặc nhiều object/dòng)
_OBJ_RE = re.compile(r'\{[^{}]*"timestamp"[^{}]*\}')


@dataclass
class RawRecord:
    line_no: int
    data: dict


class SnortAlertParser:
    def __init__(self) -> None:
        self.total_lines = 0
        self.parsed = 0
        self.failed = 0

    def parse_line(self, line: str):
        line = line.strip()
        if not line:
            return
        # Trường hợp chuẩn: cả dòng là 1 JSON object
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and "timestamp" in obj:
                yield obj
                return
        except json.JSONDecodeError:
            pass
        # Fallback: tìm các object nằm trong dòng (kể cả khi dấu " bị escape)
        found = False
        for m in _OBJ_RE.finditer(line.replace('\\"', '"')):
            try:
                yield json.loads(m.group())
                found = True
            except json.JSONDecodeError:
                continue
        if not found:
            raise ValueError("không parse được dòng")

    def parse_file(self, path: Union[str, Path]) -> Iterator[RawRecord]:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, 1):
                self.total_lines += 1
                try:
                    for obj in self.parse_line(line):
                        self.parsed += 1
                        yield RawRecord(line_no, obj)
                except ValueError as e:
                    if line.strip():
                        self.failed += 1
                        log.warning("line %d: %s", line_no, e)
