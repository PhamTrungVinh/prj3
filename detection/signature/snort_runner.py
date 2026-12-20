"""Chạy Snort 3 cho từng capture, lưu log vào thư mục do FileManager quy định."""
from __future__ import annotations

import logging
import shutil
import subprocess
import hashlib
from pathlib import Path
from typing import Optional

from detection.base import DetectionResult, DetectionStatus
from models import CaptureInfo
from storage.file_manager import FileManager

logger = logging.getLogger(__name__)

# Các field alert_json mà Normalizer cần. `seconds` cho thời gian UTC đầy đủ năm;
# *_addr/*_port cho endpoint không mơ hồ (nhất là IPv6); msg/priority là dự phòng khi
# không có file .rules.
DEFAULT_ALERT_FIELDS = (
    "seconds timestamp pkt_num proto pkt_gen pkt_len dir "
    "src_addr src_port dst_addr dst_port src_ap dst_ap "
    "rule action msg priority"
)


class SnortRunner:
    name = "snort"

    def __init__(
        self,
        files: FileManager,
        snort_bin: str = "snort",
        snort_conf: str | Path = "/usr/local/etc/snort/snort.lua",
        timeout: int = 600,
        extra_args: Optional[list[str]] = None,  # vd: ["--rule-path", "/etc/snort/rules"]
        skip_done: bool = True,
        alert_fields: str = DEFAULT_ALERT_FIELDS,
        fingerprint_paths: Optional[list[Path]] = None,
    ):
        self.files = files
        self.snort_bin = snort_bin
        self.snort_conf = Path(snort_conf)
        self.timeout = timeout
        self.extra_args = extra_args or []
        self.skip_done = skip_done
        self.alert_fields = alert_fields
        self.fingerprint_paths = [Path(p) for p in (fingerprint_paths or [])]
        self._fp: Optional[str] = None

    def _fingerprint(self) -> str:
        if self._fp is None:                     # tính 1 lần cho cả lô
            h = hashlib.sha256()
            for p in self.fingerprint_paths:
                files = (sorted(f for f in p.rglob("*")
                                if f.suffix in {".rules", ".lua", ".config"})
                        if p.is_dir() else [p])
                for f in files:
                    if f.is_file():
                        h.update(f.name.encode())
                        h.update(f.read_bytes())
            self._fp = h.hexdigest()
        return self._fp
    # ---------- kiểm tra môi trường ----------
    def check(self) -> None:
        """Gọi 1 lần trước khi chạy hàng loạt: kiểm tra binary và snort.lua."""
        if shutil.which(self.snort_bin) is None:
            raise RuntimeError(f"Không tìm thấy snort: {self.snort_bin}")
        if not self.snort_conf.is_file():
            raise FileNotFoundError(self.snort_conf)

        result = subprocess.run(
            [self.snort_bin, "-c", str(self.snort_conf), "-T", *self.extra_args],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Snort config không hợp lệ:\n{result.stderr[-2000:]}")

    def _build_cmd(self, capture: CaptureInfo, snort_dir: Path) -> list[str]:
        # --lua gán lại cả bảng alert_json nên phải đặt cả file lẫn fields ở đây,
        # nếu không fields trong snort.lua sẽ bị ghi đè về mặc định.
        lua = f"alert_json = {{ file = true, fields = '{self.alert_fields}' }}"
        return [
            self.snort_bin,
            "-c", str(self.snort_conf),
            "-r", str(capture.file_path),
            "-l", str(snort_dir),
            "-A", "alert_json",
            "--lua", lua,
            "-k", "none",  # không bỏ packet vì sai checksum
            "-q",
            *self.extra_args,
        ]

    # ---------- chạy ----------
    def run(self, capture: CaptureInfo) -> DetectionResult:
        snort_dir = self.files.snort_dir(capture)
        alert_file = self.files.snort_alert_file(capture)
        result_file = self.files.snort_result_file(capture)
        cmd = self._build_cmd(capture, snort_dir)
        fp = self._fingerprint()

        # Chỉ dùng lại kết quả cũ nếu thành công VÀ chạy bằng đúng lệnh hiện tại
        # (đổi fields/rules/config thì phải chạy lại, tránh dùng log thiếu field).
        if self.skip_done:
            prev = self.files.read_json(result_file)
            if (prev and prev.get("status") == DetectionStatus.DONE.value
                    and prev.get("details", {}).get("cmd") == cmd
                    and prev.get("details", {}).get("fingerprint") == fp):
                logger.info("Bỏ qua (đã xử lý): %s", capture.capture_id)
                return DetectionResult(
                    detector=self.name,
                    capture_id=capture.capture_id,
                    status=DetectionStatus.DONE,
                    output_file=alert_file if alert_file.exists() else None,
                    cached=True,
                    details=prev.get("details", {}),
                )

        # xoá alert cũ (nếu chạy lại) để không lẫn kết quả
        alert_file.unlink(missing_ok=True)

        status = DetectionStatus.DONE
        error: Optional[str] = None

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            (snort_dir / "snort_stdout.log").write_text(proc.stdout)
            (snort_dir / "snort_stderr.log").write_text(proc.stderr)

            if proc.returncode != 0:
                status = DetectionStatus.FAILED
                error = f"snort exit {proc.returncode}: {proc.stderr[-500:]}"
        except subprocess.TimeoutExpired:
            status, error = DetectionStatus.FAILED, f"snort timeout sau {self.timeout}s"
        except FileNotFoundError:
            status, error = DetectionStatus.FAILED, f"không tìm thấy snort: {self.snort_bin}"
        except OSError as e:
            status, error = DetectionStatus.FAILED, f"lỗi hệ thống: {e}"

        result = DetectionResult(
            detector=self.name,
            capture_id=capture.capture_id,
            status=status,
            # Không có alert nào thì Snort có thể không tạo file -> None
            output_file=(
                alert_file
                if status == DetectionStatus.DONE and alert_file.exists()
                else None
            ),
            error=error,
            details={"cmd": cmd, "fingerprint": fp},
        )
        self.files.write_json(result_file, result.to_dict())
        return result
