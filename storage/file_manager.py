"""Quy ước đường dẫn output cho mọi module.

output/
└── <capture_id>/
    ├── capture.json
    ├── snort/       (alert_json.txt, result.json, *.log)
    ├── behavior/
    └── normalized/
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from models import CaptureInfo

SNORT_ALERT_FILE = "alert_json.txt"
SNORT_RESULT_FILE = "result.json"
CAPTURE_META_FILE = "capture.json"
CORRELATION_INCIDENTS_FILE = "incidents.json"

class FileManager:
    def __init__(self, output_dir: str | Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ---------- thư mục ----------
    def capture_dir(self, capture: CaptureInfo) -> Path:
        return self._ensure(self.output_dir / capture.capture_id)

    def snort_dir(self, capture: CaptureInfo) -> Path:
        return self._ensure(self.capture_dir(capture) / "snort")

    def behavior_dir(self, capture: CaptureInfo) -> Path:
        return self._ensure(self.capture_dir(capture) / "behavior")

    def normalized_dir(self, capture: CaptureInfo) -> Path:
        return self._ensure(self.capture_dir(capture) / "normalized")

    def correlation_dir(self, capture: CaptureInfo) -> Path:
        return self._ensure(self.capture_dir(capture) / "correlation")

    # ---------- file ----------
    def capture_meta_file(self, capture: CaptureInfo) -> Path:
        return self.capture_dir(capture) / CAPTURE_META_FILE

    def snort_alert_file(self, capture: CaptureInfo) -> Path:
        return self.snort_dir(capture) / SNORT_ALERT_FILE

    def snort_result_file(self, capture: CaptureInfo) -> Path:
        return self.snort_dir(capture) / SNORT_RESULT_FILE

    def incidents_file(self, capture: CaptureInfo) -> Path:
        return self.correlation_dir(capture) / CORRELATION_INCIDENTS_FILE

    # ---------- JSON ----------
    def write_capture_meta(self, capture: CaptureInfo) -> Path:
        path = self.capture_meta_file(capture)
        self.write_json(path, capture.to_dict())
        return path

    @staticmethod
    def write_json(path: Path, data: Any) -> None:
        """Ghi atomic: ghi file tạm rồi đổi tên, tránh file dở dang khi crash."""
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        os.replace(tmp, path)

    @staticmethod
    def read_json(path: Path) -> Optional[dict]:
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    @staticmethod
    def _ensure(path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        return path
