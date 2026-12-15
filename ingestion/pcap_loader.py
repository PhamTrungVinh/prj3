"""Tìm file PCAP/PCAPNG, lấy metadata, tạo capture_id. Không gọi Snort."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Optional

from models import CaptureInfo

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}


class PcapLoader:
    def __init__(
        self,
        input_dir: str | Path,
        exclude_dirs: Optional[Iterable[str | Path]] = None,
    ):
        """
        Args:
            input_dir:    thư mục chứa PCAP (quét đệ quy).
            exclude_dirs: các thư mục bỏ qua (vd: output_dir nếu nằm trong input_dir).
        """
        self.input_dir = Path(input_dir)
        self.exclude_dirs = [Path(d).resolve() for d in (exclude_dirs or [])]

        if not self.input_dir.exists():
            raise FileNotFoundError(self.input_dir)
        if not self.input_dir.is_dir():
            raise NotADirectoryError(self.input_dir)

    def discover(self) -> Iterator[Path]:
        for path in sorted(self.input_dir.rglob("*")):
            try:
                if not path.is_file():
                    continue
                if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    continue
                if path.stat().st_size == 0:
                    continue
                resolved = path.resolve()
                if any(ex in resolved.parents for ex in self.exclude_dirs):
                    continue
                yield path
            except OSError as e:
                logger.warning("Không truy cập được %s: %s", path, e)

    @staticmethod
    def _calculate_hash(path: Path) -> str:
        sha256 = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _build_capture(
        self,
        path: Path,
        dataset: Optional[str],
        labels: Optional[dict[str, str]],
    ) -> CaptureInfo:
        stat = path.stat()
        file_hash = self._calculate_hash(path)
        rel = path.relative_to(self.input_dir).as_posix()

        # ưu tiên key là đường dẫn tương đối, fallback về tên file
        label = None
        if labels:
            label = labels.get(rel) or labels.get(path.name)

        return CaptureInfo(
            capture_id=f"cap_{file_hash[:16]}",
            file_name=path.name,
            file_path=path.resolve(),
            relative_path=rel,
            file_size=stat.st_size,
            file_hash=file_hash,
            modified_time=datetime.fromtimestamp(
                stat.st_mtime, tz=timezone.utc
            ).isoformat(),
            dataset=dataset,
            label=label,
        )

    def load(
        self,
        dataset: Optional[str] = None,
        labels: Optional[dict[str, str]] = None,
    ) -> list[CaptureInfo]:
        captures: list[CaptureInfo] = []
        seen: set[str] = set()

        for path in self.discover():
            try:
                cap = self._build_capture(path, dataset, labels)
            except OSError as e:
                logger.error("Bỏ qua %s: %s", path, e)
                continue

            if cap.capture_id in seen:
                logger.warning("Nội dung trùng lặp, bỏ qua: %s", path)
                continue

            seen.add(cap.capture_id)
            captures.append(cap)

        return captures
