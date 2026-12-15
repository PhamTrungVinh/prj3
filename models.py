"""Các model dùng chung cho toàn bộ pipeline."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Optional


class CaptureStatus(str, Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    DONE = "done"
    FAILED = "failed"


@dataclass
class CaptureInfo:
    capture_id: str
    file_name: str
    file_path: Path
    relative_path: str
    file_size: int
    file_hash: str
    modified_time: str
    dataset: Optional[str] = None
    label: Optional[str] = None
    status: CaptureStatus = CaptureStatus.PENDING
    error: Optional[str] = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["file_path"] = str(self.file_path)
        data["status"] = self.status.value
        return data
