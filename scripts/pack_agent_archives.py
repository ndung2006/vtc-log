#!/usr/bin/env python3
"""Đóng gói archives.json của Wazuh manager vào log gốc theo ngày.

Log agent (Windows/Linux/NMX) đi thẳng vào manager, không qua syslog-ng nên
không có trong /raw. Job hằng ngày (container integrity, 00:10) nén phần
archives của ngày trước vào <raw>/agent/<năm>/<tháng>/<ngày>/archives.json.gz
để manifest tính băm chung với log syslog.

SKELETON: hiện nén toàn bộ file archives.json được chỉ định. Khi vận hành thật
phải lọc đúng khoảng ngày (archives.json xoay theo ngày trên manager) và xác
nhận định dạng/đường dẫn file theo phiên bản Wazuh đã ghim ở GĐ1.

Dùng:
  python3 pack_agent_archives.py --archives /data/wazuh/logs/archives/archives.json \
      --raw /data/raw --date 2026-12-19
"""
import argparse
import gzip
import os
import shutil
import sys


def pack_archives(archives_path, raw_dir, date_str):
    year, month, day = date_str.split("-")
    out_dir = os.path.join(raw_dir, "agent", year, month, day)
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "archives.json.gz")
    with open(archives_path, "rb") as src, gzip.open(out_path, "wb") as dst:
        shutil.copyfileobj(src, dst)
    return out_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", required=True, help="File archives.json của manager")
    parser.add_argument("--raw", required=True)
    parser.add_argument("--date", required=True, help="YYYY-MM-DD của dữ liệu đóng gói")
    args = parser.parse_args(argv)
    out_path = pack_archives(args.archives, args.raw, args.date)
    print(f"da dong goi: {out_path} ({os.path.getsize(out_path)} byte)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
