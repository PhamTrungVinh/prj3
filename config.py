"""Cấu hình chạy NetScope. Không phụ thuộc argparse (main.py lo việc đó)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


class ConfigError(ValueError):
    """Cấu hình không hợp lệ (đường dẫn không tồn tại, giá trị sai...)."""


@dataclass
class Config:
    input_dir: Path
    output_dir: Path

    # --- Snort ---
    snort_bin: str = "snort"
    snort_conf: Path = Path("snort/config/snort.lua")
    rule_path: Optional[Path] = None             # thư mục/file .rules (cho Snort và catalog)
    classification_path: Optional[Path] = None   # classification.config (tuỳ chọn)
    snort_timeout: int = 600

    # --- Dữ liệu ---
    dataset: Optional[str] = None
    labels_path: Optional[Path] = None           # JSON {đường_dẫn_tương_đối: label}

    # --- Chạy ---
    workers: int = 1
    force: bool = False                          # chạy lại cả capture đã xử lý
    skip_check: bool = False                     # bỏ qua `snort -T`

    # --- Normalizer (chỉ dùng khi log không có field `seconds`) ---
    year: Optional[int] = None
    date_order: Optional[str] = None             # "dmy" | "mdy"

    def validate(self) -> None:
        if not self.input_dir.is_dir():
            raise ConfigError(f"input không phải thư mục: {self.input_dir}")
        if self.workers < 1:
            raise ConfigError("workers phải >= 1")
        if self.snort_timeout < 1:
            raise ConfigError("timeout phải >= 1")
        if self.date_order not in (None, "dmy", "mdy"):
            raise ConfigError("date_order phải là 'dmy' hoặc 'mdy'")
        if not self.skip_check and not self.snort_conf.is_file():
            raise ConfigError(f"không thấy snort.lua: {self.snort_conf}")
        for name in ("rule_path", "classification_path", "labels_path"):
            p = getattr(self, name)
            if p is not None and not p.exists():
                raise ConfigError(f"{name} không tồn tại: {p}")

    def load_labels(self) -> Optional[dict[str, str]]:
        if self.labels_path is None:
            return None
        try:
            data = json.loads(self.labels_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise ConfigError(f"không đọc được labels {self.labels_path}: {e}") from e
        if not isinstance(data, dict):
            raise ConfigError("file labels phải là JSON object {đường_dẫn: label}")
        return {str(k): str(v) for k, v in data.items()}

    @property
    def snort_extra_args(self) -> list[str]:
        return ["--rule-path", str(self.rule_path)] if self.rule_path else []

    @property
    def normalizer_kwargs(self) -> dict:
        kw: dict = {}
        if self.year is not None:
            kw["year"] = self.year
        if self.date_order is not None:
            kw["day_first"] = self.date_order == "dmy"
        return kw
