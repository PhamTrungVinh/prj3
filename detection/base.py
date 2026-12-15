"""Interface chung cho mọi detector (Snort, behavior, ...)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Protocol

from models import CaptureInfo


class DetectionStatus(str, Enum):
    DONE = "done"
    FAILED = "failed"


@dataclass
class DetectionResult:
    detector: str                       # "snort", "behavior", ...
    capture_id: str
    status: DetectionStatus
    output_file: Optional[Path] = None  # file kết quả cho Normalizer (có thể None)
    error: Optional[str] = None
    cached: bool = False                # True nếu lấy từ kết quả đã chạy trước đó
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == DetectionStatus.DONE

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "capture_id": self.capture_id,
            "status": self.status.value,
            "output_file": str(self.output_file) if self.output_file else None,
            "error": self.error,
            "cached": self.cached,
            "details": self.details,
        }


class Detector(Protocol):
    name: str

    def run(self, capture: CaptureInfo) -> DetectionResult: ...
