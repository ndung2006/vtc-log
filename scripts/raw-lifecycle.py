#!/usr/bin/env python3
"""Vòng đời log gốc trên HOST log-hn-01: đóng file, khóa bất biến, xóa hết hạn.

Chạy trên host (không phải container) vì chattr +i cần quyền host. Thứ tự
hằng ngày, khớp docs/quy-trinh.md:
  00:05 host: raw-lifecycle.py close   (nén .gz file ngày hôm trước,
                                        chattr +i từng file bằng chứng)
  00:10 integrity: pack archives agent + manifest (băm file .gz đã đóng)
  hằng tuần/tháng: raw-lifecycle.py expire (xóa file quá hạn lưu)

Mặc định DRY-RUN: chỉ in kế hoạch, không đổi file nào. Thêm --apply để
thực thi nén/xóa; thêm --apply-immutable (chỉ khi chạy root) để đặt/gỡ
chattr +i. Không bao giờ đụng file của ngày hôm nay. Xóa hết hạn chỉ khi
manifest của ngày đó tồn tại (bằng chứng đã được băm + neo ra ngoài),
mỗi lần xóa ghi audit JSONL.

  python3 raw-lifecycle.py close  --raw /data/raw --apply --apply-immutable
  python3 raw-lifecycle.py expire --raw /data/raw --manifest-dir /data/manifest \
      --retention-days 365 --audit /data/manifest/raw-expire-audit.jsonl \
      --apply --apply-immutable
"""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone

EVIDENCE_SUFFIXES = (".log", ".log.gz")


def is_evidence(name):
    return name.endswith(EVIDENCE_SUFFIXES) and not name.endswith(".envelope.log")


def day_dirs(raw_dir):
    """Các thư mục ngày (date, path) trong raw và raw/agent."""
    found = []
    for base in (raw_dir, os.path.join(raw_dir, "agent")):
        if not os.path.isdir(base):
            continue
        for year in sorted(os.listdir(base)):
            year_dir = os.path.join(base, year)
            if not (year.isdigit() and len(year) == 4 and os.path.isdir(year_dir)):
                continue
            for month in sorted(os.listdir(year_dir)):
                month_dir = os.path.join(year_dir, month)
                if not (month.isdigit() and os.path.isdir(month_dir)):
                    continue
                for day in sorted(os.listdir(month_dir)):
                    day_dir = os.path.join(month_dir, day)
                    if not (day.isdigit() and os.path.isdir(day_dir)):
                        continue
                    try:
                        found.append((date(int(year), int(month), int(day)), day_dir))
                    except ValueError:
                        continue
    return sorted(found)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _chattr(flag, path):
    subprocess.run(["chattr", flag, path], check=True,
                   capture_output=True, text=True)


def plan_close(raw_dir, today):
    """Kế hoạch đóng file: mọi file .log của các ngày trước hôm nay chưa nén."""
    actions = []
    for day, day_dir in day_dirs(raw_dir):
        if day >= today:
            continue
        for name in sorted(os.listdir(day_dir)):
            if name.endswith(".log"):
                actions.append({
                    "action": "compress",
                    "path": os.path.join(day_dir, name),
                    "evidence": is_evidence(name),
                    "date": day.isoformat(),
                })
            elif name.endswith(".log.gz") and is_evidence(name):
                actions.append({
                    "action": "immutable",
                    "path": os.path.join(day_dir, name),
                    "evidence": True,
                    "date": day.isoformat(),
                })
    return actions


def compress_file(path):
    """Nén .gz, kiểm chứng giải nén khớp bản gốc rồi mới xóa bản gốc."""
    gz_path = path + ".gz"
    tmp_path = gz_path + ".tmp"
    original_hash = sha256_file(path)
    with open(path, "rb") as src, gzip.open(tmp_path, "wb") as dst:
        shutil.copyfileobj(src, dst)
    digest = hashlib.sha256()
    with gzip.open(tmp_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != original_hash:
        os.remove(tmp_path)
        raise RuntimeError(f"nen loi, giu nguyen ban goc: {path}")
    os.replace(tmp_path, gz_path)
    os.remove(path)
    return gz_path


def run_close(raw_dir, today=None, apply=False, apply_immutable=False):
    today = today or date.today()
    actions = plan_close(raw_dir, today)
    done = []
    for action in actions:
        if not apply:
            done.append({**action, "result": "dry-run"})
            continue
        if action["action"] == "compress":
            gz_path = compress_file(action["path"])
            result = f"compressed -> {os.path.basename(gz_path)}"
            target = gz_path
        else:
            result = "already compressed"
            target = action["path"]
        if apply_immutable and action["evidence"]:
            if os.geteuid() != 0:
                result += "; BO QUA chattr +i (khong phai root)"
            else:
                _chattr("+i", target)
                result += "; chattr +i"
        done.append({**action, "result": result})
    return done


def plan_expire(raw_dir, manifest_dir, today, retention_days):
    """Kế hoạch xóa: thư mục ngày cũ hơn hạn lưu VÀ đã có manifest ngày đó."""
    cutoff = today - timedelta(days=retention_days)
    actions = []
    for day, day_dir in day_dirs(raw_dir):
        if day >= today or day >= cutoff:
            continue
        manifest = os.path.join(manifest_dir, f"manifest-{day.isoformat()}.json")
        has_manifest = os.path.isfile(manifest)
        for name in sorted(os.listdir(day_dir)):
            actions.append({
                "action": "delete" if has_manifest else "skip-no-manifest",
                "path": os.path.join(day_dir, name),
                "date": day.isoformat(),
                "manifest": manifest if has_manifest else None,
            })
    return actions


def run_expire(raw_dir, manifest_dir, today=None, retention_days=365,
               apply=False, apply_immutable=False, audit_path=None):
    today = today or date.today()
    actions = plan_expire(raw_dir, manifest_dir, today, retention_days)
    done = []
    for action in actions:
        if action["action"] != "delete":
            done.append({**action, "result": "giu lai: chua co manifest ngay nay"})
            continue
        if not apply:
            done.append({**action, "result": "dry-run"})
            continue
        path = action["path"]
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "action": "expire-delete",
            "path": os.path.relpath(path, raw_dir),
            "date": action["date"],
            "size": os.path.getsize(path),
            "sha256": sha256_file(path),
            "retention_days": retention_days,
            "user": os.environ.get("USER", ""),
        }
        if apply_immutable and os.geteuid() == 0:
            try:
                _chattr("-i", path)
            except subprocess.CalledProcessError:
                pass  # file chưa đặt +i thì thôi
        os.remove(path)
        if audit_path:
            with open(audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        done.append({**action, "result": "deleted", "audit": record})
    if apply:
        for _day, day_dir in day_dirs(raw_dir):
            if os.path.isdir(day_dir) and not os.listdir(day_dir):
                os.rmdir(day_dir)
    return done


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("close", "expire"):
        p = sub.add_parser(name)
        p.add_argument("--raw", required=True)
        p.add_argument("--today", default="", help="YYYY-MM-DD, chi de test")
        p.add_argument("--apply", action="store_true",
                       help="thuc thi that (mac dinh dry-run)")
        p.add_argument("--apply-immutable", action="store_true",
                       help="dat/go chattr +i (chi khi chay root)")
        if name == "expire":
            p.add_argument("--manifest-dir", required=True)
            p.add_argument("--retention-days", type=int,
                           default=int(os.environ.get("RETENTION_RAW_DAYS", "365")))
            p.add_argument("--audit", default="",
                           help="file audit JSONL moi lan xoa")
    args = parser.parse_args(argv)
    today = date.fromisoformat(args.today) if args.today else date.today()

    if args.command == "close":
        results = run_close(args.raw, today, args.apply, args.apply_immutable)
    else:
        results = run_expire(args.raw, args.manifest_dir, today,
                             args.retention_days, args.apply,
                             args.apply_immutable, args.audit or None)
    mode = "APPLY" if args.apply else "DRY-RUN"
    for item in results:
        print(f"[{mode}] {item['action']} {item['path']} — {item['result']}")
    print(f"{mode}: {len(results)} hanh dong")
    return 0


if __name__ == "__main__":
    sys.exit(main())
