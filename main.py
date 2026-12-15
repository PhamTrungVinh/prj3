"""CLI của NetScope.

    python -m netscope --input datasets/ --output output/ \
        --snort-conf snort/config/snort.lua --rule-path snort/rules --workers 4

Mã thoát: 0 = mọi capture thành công; 1 = có capture lỗi hoặc không tìm thấy PCAP;
          2 = cấu hình/môi trường không hợp lệ.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional, Sequence

from config import Config, ConfigError
from pipeline import Pipeline
from utils.logger import setup_logging

log = logging.getLogger("netscope")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netscope", description="NetScope: PCAP -> Snort -> sự kiện chuẩn hóa")
    p.add_argument("--input", "-i", required=True, type=Path, help="thư mục chứa PCAP/PCAPNG (quét đệ quy)")
    p.add_argument("--output", "-o", required=True, type=Path, help="thư mục lưu kết quả")

    g = p.add_argument_group("Snort")
    g.add_argument("--snort-bin", default="snort", help="binary Snort 3 (mặc định: snort)")
    g.add_argument("--snort-conf", type=Path, default=Path("snort/config/snort.lua"),
                   help="đường dẫn snort.lua (mặc định: snort/config/snort.lua)")
    g.add_argument("--rule-path", type=Path, default=None,
                   help="file/thư mục .rules: truyền cho Snort và nạp catalog để làm giàu event")
    g.add_argument("--classification", type=Path, default=None, help="classification.config (tuỳ chọn)")
    g.add_argument("--timeout", type=int, default=600, help="timeout mỗi PCAP, giây (mặc định: 600)")
    g.add_argument("--skip-check", action="store_true", help="bỏ qua kiểm tra `snort -T`")

    d = p.add_argument_group("dữ liệu")
    d.add_argument("--dataset", default=None, help="tên dataset, ghi vào metadata")
    d.add_argument("--labels", type=Path, default=None,
                   help="file JSON {đường_dẫn_tương_đối_hoặc_tên_file: label}")

    r = p.add_argument_group("chạy")
    r.add_argument("--workers", "-w", type=int, default=1, help="số PCAP xử lý song song (mặc định: 1)")
    r.add_argument("--force", action="store_true", help="chạy lại cả capture đã xử lý")
    r.add_argument("--verbose", "-v", action="store_true", help="log chi tiết")

    n = p.add_argument_group("thời gian (chỉ dùng khi log Snort không có field `seconds`)")
    n.add_argument("--year", type=int, default=None, help="năm giả định cho timestamp không có năm")
    n.add_argument("--date-order", choices=["dmy", "mdy"], default=None,
                   help="thứ tự ngày/tháng trong timestamp của Snort")
    return p


def config_from_args(args: argparse.Namespace) -> Config:
    return Config(
        input_dir=args.input,
        output_dir=args.output,
        snort_bin=args.snort_bin,
        snort_conf=args.snort_conf,
        rule_path=args.rule_path,
        classification_path=args.classification,
        snort_timeout=args.timeout,
        dataset=args.dataset,
        labels_path=args.labels,
        workers=args.workers,
        force=args.force,
        skip_check=args.skip_check,
        year=args.year,
        date_order=args.date_order,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)

    try:
        cfg = config_from_args(args)
        cfg.validate()
        summary = Pipeline(cfg).run()
    except (ConfigError, FileNotFoundError, NotADirectoryError, RuntimeError) as e:
        log.error("%s", e)
        return 2
    except KeyboardInterrupt:
        log.error("đã dừng bởi người dùng (kết quả các capture xong trước đó vẫn được giữ)")
        return 130

    if summary.total == 0:
        log.error("không tìm thấy file PCAP/PCAPNG nào trong %s", cfg.input_dir)
        return 1
    return 0 if summary.ok else 1


if __name__ == "__main__":
    sys.exit(main())
