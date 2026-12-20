"""Pipeline: điều phối luồng xử lý cho từng capture.

    PcapLoader -> [Detector, ...] -> Normalizer -> (correlation, analysis: làm sau)

Mỗi capture độc lập với nhau nên có thể chạy song song (config.workers > 1).
Lỗi ở một capture không làm dừng cả pipeline.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from config import Config
from detection.base import Detector, DetectionResult
from detection.signature.snort_runner import SnortRunner
from ingestion.pcap_loader import PcapLoader
from models import CaptureInfo, CaptureStatus
from normalization.normalizer import normalize_capture
from normalization.rule_catalog import RuleCatalog, build_catalog
from storage.file_manager import FileManager

log = logging.getLogger(__name__)

SUMMARY_FILE = "summary.json"


@dataclass
class CaptureReport:
    capture_id: str
    relative_path: str
    status: str
    error: Optional[str] = None
    cached: bool = False                          # mọi detector đều dùng lại kết quả cũ
    events: int = 0                               # số event đã chuẩn hóa
    events_file: Optional[str] = None
    detectors: dict[str, str] = field(default_factory=dict)   # tên -> done/failed

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class PipelineSummary:
    started_at: str
    finished_at: str
    total: int
    done: int
    failed: int
    events: int
    captures: list[CaptureReport]

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "captures"}
        d["captures"] = [c.to_dict() for c in self.captures]
        return d


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Pipeline:
    def __init__(self, config: Config) -> None:
        self.cfg = config
        self.files = FileManager(config.output_dir)
        self.loader = PcapLoader(config.input_dir, exclude_dirs=[config.output_dir])
        self.snort = SnortRunner(
            self.files,
            snort_bin=config.snort_bin,
            snort_conf=config.snort_conf,
            timeout=config.snort_timeout,
            extra_args=config.snort_extra_args,
            skip_done=not config.force,
            fingerprint_paths=[p for p in (config.snort_conf, config.rule_path) if p],
        )
        # Thêm detector mới (behavior...) vào danh sách này.
        self.detectors: list[Detector] = [self.snort]
        self.catalog: Optional[RuleCatalog] = None

    # ------------------------------------------------------------------
    def _prepare(self) -> None:
        if not self.cfg.skip_check:
            self.snort.check()
        if self.cfg.rule_path:
            self.catalog = build_catalog(self.cfg.rule_path, self.cfg.classification_path)
            if not self.catalog.rules:
                log.warning("không nạp được rule nào từ %s (event sẽ thiếu signature/category)",
                            self.cfg.rule_path)

    def process_capture(self, capture: CaptureInfo) -> CaptureReport:
        """Chạy mọi detector rồi chuẩn hóa cho 1 capture. Không ném lỗi ra ngoài."""
        capture.status = CaptureStatus.PROCESSING
        results: list[DetectionResult] = []
        stats: Optional[dict] = None

        try:
            self.files.write_capture_meta(capture)
            results = [d.run(capture) for d in self.detectors]
            errors = [f"{r.detector}: {r.error}" for r in results if not r.ok]

            # Hiện mới có normalizer cho Snort; detector khác sẽ nối vào sau.
            snort_result = next((r for r in results if r.detector == self.snort.name), None)
            if snort_result is not None:
                stats = normalize_capture(
                    capture, snort_result, self.files,
                    catalog=self.catalog, **self.cfg.normalizer_kwargs,
                )

            capture.status = CaptureStatus.FAILED if errors else CaptureStatus.DONE
            capture.error = "; ".join(errors) or None
        except Exception as e:  # noqa: BLE001 - một capture lỗi không được làm sập cả lô
            log.exception("lỗi khi xử lý %s", capture.relative_path)
            capture.status = CaptureStatus.FAILED
            capture.error = f"{type(e).__name__}: {e}"

        try:
            self.files.write_capture_meta(capture)
        except OSError as e:
            log.error("không ghi được capture.json của %s: %s", capture.capture_id, e)

        return CaptureReport(
            capture_id=capture.capture_id,
            relative_path=capture.relative_path,
            status=capture.status.value,
            error=capture.error,
            cached=bool(results) and all(r.cached for r in results),
            events=(stats or {}).get("normalized", 0),
            events_file=(stats or {}).get("events_file"),
            detectors={r.detector: r.status.value for r in results},
        )

    # ------------------------------------------------------------------
    def run(self) -> PipelineSummary:
        started = _now()
        self._prepare()

        captures = self.loader.load(self.cfg.dataset, self.cfg.load_labels())
        total = len(captures)
        log.info("tìm thấy %d capture trong %s", total, self.cfg.input_dir)

        reports: list[CaptureReport] = []
        if self.cfg.workers <= 1:
            for cap in captures:
                reports.append(self.process_capture(cap))
                self._log_progress(len(reports), total, reports[-1])
        else:
            with ThreadPoolExecutor(max_workers=self.cfg.workers) as pool:
                futures = [pool.submit(self.process_capture, c) for c in captures]
                for fut in as_completed(futures):
                    reports.append(fut.result())
                    self._log_progress(len(reports), total, reports[-1])

        reports.sort(key=lambda r: r.relative_path)   # kết quả ổn định, không phụ thuộc thứ tự hoàn thành
        done = sum(r.status == CaptureStatus.DONE.value for r in reports)
        summary = PipelineSummary(
            started_at=started,
            finished_at=_now(),
            total=total,
            done=done,
            failed=total - done,
            events=sum(r.events for r in reports),
            captures=reports,
        )
        self.files.write_json(self.cfg.output_dir / SUMMARY_FILE, summary.to_dict())
        log.info("xong: %d thành công, %d lỗi, %d event -> %s",
                 summary.done, summary.failed, summary.events,
                 self.cfg.output_dir / SUMMARY_FILE)
        return summary

    @staticmethod
    def _log_progress(i: int, total: int, r: CaptureReport) -> None:
        tag = "OK  " if r.status == CaptureStatus.DONE.value else "FAIL"
        extra = " (cache)" if r.cached else ""
        msg = f"[{i}/{total}] {tag} {r.relative_path} -> {r.events} event{extra}"
        if r.error:
            log.error("%s | %s", msg, r.error)
        else:
            log.info(msg)
