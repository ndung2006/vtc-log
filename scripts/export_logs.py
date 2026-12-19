#!/usr/bin/env python3
"""Tìm và xuất log gốc phục vụ điều tra.

Tìm trong /raw (kể cả .gz, gồm cả archives agent) theo từ khóa/IP và khoảng
ngày, xuất gói kết quả kèm SHA-256 của gói và ghi audit record
(ai xuất, lúc nào, khoảng thời gian, từ khóa) vào file audit JSONL.
Mọi lần xuất đều phải được lãnh đạo phòng KTCN duyệt (quy trình ở docs/quy-trinh.md).

Dùng:
  python3 export_logs.py --raw /data/raw --keyword 203.0.113.77 \
      --from 2026-12-01 --to 2026-12-19 --out /tmp/xuat --user nguyen.a
"""
import argparse
import gzip
import hashlib
import json
import os
import sys
from datetime import date, datetime, timedelta, timezone


def _iter_day_files(raw_dir, day):
    roots = [
        os.path.join(raw_dir, f"{day:%Y}", f"{day:%m}", f"{day:%d}"),
        os.path.join(raw_dir, "agent", f"{day:%Y}", f"{day:%m}", f"{day:%d}"),
    ]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in sorted(filenames):
                if name.endswith(".envelope.log"):
                    continue
                yield os.path.join(dirpath, name)


def _read_lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        yield from fh


def search_raw(raw_dir, keyword, date_from, date_to):
    """Trả danh sách (đường dẫn tương đối, dòng khớp) trong khoảng ngày."""
    hits = []
    day = date_from
    while day <= date_to:
        for path in _iter_day_files(raw_dir, day):
            rel = os.path.relpath(path, raw_dir)
            for line in _read_lines(path):
                if keyword in line:
                    hits.append((rel, line.rstrip("\n")))
        day += timedelta(days=1)
    return hits


def export_logs(raw_dir, keyword, date_from, date_to, out_dir, user,
                audit_log=None):
    hits = search_raw(raw_dir, keyword, date_from, date_to)
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    package_name = f"export-{stamp}.log"
    package_path = os.path.join(out_dir, package_name)
    with open(package_path, "w", encoding="utf-8") as fh:
        for rel, line in hits:
            fh.write(f"{rel}\t{line}\n")
    package_sha256 = hashlib.sha256(
        open(package_path, "rb").read()).hexdigest()
    record = {
        "exported_by": user,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "keyword": keyword,
        "date_from": date_from.isoformat(),
        "date_to": date_to.isoformat(),
        "hits": len(hits),
        "package": package_name,
        "package_sha256": package_sha256,
    }
    audit_log = audit_log or os.path.join(out_dir, "export-audit.jsonl")
    with open(audit_log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", required=True)
    parser.add_argument("--keyword", required=True, help="IP hoặc từ khóa cần tìm")
    parser.add_argument("--from", dest="date_from", required=True, help="YYYY-MM-DD")
    parser.add_argument("--to", dest="date_to", required=True, help="YYYY-MM-DD")
    parser.add_argument("--out", required=True, help="Thư mục chứa gói xuất")
    parser.add_argument("--user", required=True, help="Người xuất (ghi audit)")
    parser.add_argument("--audit-log", help="File audit JSONL (mặc định trong --out)")
    args = parser.parse_args(argv)
    record = export_logs(
        args.raw, args.keyword,
        date.fromisoformat(args.date_from), date.fromisoformat(args.date_to),
        args.out, args.user, args.audit_log,
    )
    print(f"tim thay {record['hits']} dong; goi xuat: {record['package']}")
    print(f"SHA-256 goi xuat: {record['package_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
