#!/usr/bin/env python3
"""Manifest toàn vẹn hằng ngày cho log gốc: SHA-256 từng file + chuỗi băm.

Mỗi ngày đóng file raw của ngày trước, tính SHA-256 từng file, ghi manifest
JSON kèm hash của manifest ngày trước (chuỗi băm: sửa file cũ làm gãy chuỗi
từ ngày đó). Hash neo (anchor) in ra để gửi ra ngoài hệ thống (email lãnh đạo
phòng + NAS) làm mốc đối chiếu; ký số manifest theo tuần/tháng bằng khóa
offline giữ ngoài máy log.

Phạm vi file của một ngày: <raw>/<năm>/<tháng>/<ngày>/** và
<raw>/agent/<năm>/<tháng>/<ngày>/** (archives agent đóng gói hằng ngày).
File .envelope.log là bản chuyển tiếp, không phải bản gốc, không đưa vào manifest.

Dùng:
  python3 manifest.py create --raw /data/raw --manifest-dir /data/manifest --date 2026-12-19
  python3 manifest.py verify --raw /data/raw --manifest /data/manifest/manifest-2026-12-19.json
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def day_files(raw_dir, date_str):
    """Danh sách file raw thuộc về một ngày (đường dẫn tương đối so với raw_dir)."""
    year, month, day = date_str.split("-")
    roots = [
        os.path.join(raw_dir, year, month, day),
        os.path.join(raw_dir, "agent", year, month, day),
    ]
    found = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in sorted(filenames):
                if name.endswith(".envelope.log"):
                    continue
                full = os.path.join(dirpath, name)
                found.append(os.path.relpath(full, raw_dir))
    return sorted(found)


def previous_manifest(manifest_dir, date_str):
    """Manifest ngày gần nhất trước date_str, trả (tên file, sha256) hoặc (None, '')."""
    if not os.path.isdir(manifest_dir):
        return None, ""
    candidates = sorted(
        name for name in os.listdir(manifest_dir)
        if name.startswith("manifest-") and name.endswith(".json")
        and name < f"manifest-{date_str}.json"
    )
    if not candidates:
        return None, ""
    name = candidates[-1]
    return name, sha256_file(os.path.join(manifest_dir, name))


def create_manifest(raw_dir, manifest_dir, date_str):
    files = []
    for rel in day_files(raw_dir, date_str):
        full = os.path.join(raw_dir, rel)
        files.append({
            "path": rel,
            "sha256": sha256_file(full),
            "size": os.path.getsize(full),
        })
    prev_name, prev_hash = previous_manifest(manifest_dir, date_str)
    chain_input = prev_hash + "".join(f["sha256"] for f in files)
    anchor = hashlib.sha256(chain_input.encode()).hexdigest()
    manifest = {
        "date": date_str,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "prev_manifest": prev_name,
        "prev_manifest_sha256": prev_hash,
        "files": files,
        "anchor_sha256": anchor,
    }
    os.makedirs(manifest_dir, exist_ok=True)
    out_path = os.path.join(manifest_dir, f"manifest-{date_str}.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return out_path, manifest


def verify_manifest(raw_dir, manifest_path):
    """Trả (ok, danh sách lỗi). Phát hiện sửa dù chỉ 1 byte trong file raw."""
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    errors = []
    for entry in manifest["files"]:
        full = os.path.join(raw_dir, entry["path"])
        if not os.path.isfile(full):
            errors.append(f"THIEU FILE: {entry['path']}")
            continue
        actual = sha256_file(full)
        if actual != entry["sha256"]:
            errors.append(
                f"SAI BAM: {entry['path']} manifest={entry['sha256']} thuc-te={actual}"
            )
    chain_input = manifest.get("prev_manifest_sha256", "") + "".join(
        f["sha256"] for f in manifest["files"]
    )
    if hashlib.sha256(chain_input.encode()).hexdigest() != manifest["anchor_sha256"]:
        errors.append("SAI CHUOI BAM: anchor khong khop noi dung manifest")
    return (not errors), errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_create = sub.add_parser("create")
    p_create.add_argument("--raw", required=True)
    p_create.add_argument("--manifest-dir", required=True)
    p_create.add_argument("--date", required=True, help="YYYY-MM-DD")
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--raw", required=True)
    p_verify.add_argument("--manifest", required=True)
    args = parser.parse_args(argv)

    if args.command == "create":
        out_path, manifest = create_manifest(args.raw, args.manifest_dir, args.date)
        print(f"manifest: {out_path} ({len(manifest['files'])} file)")
        print(f"ANCHOR (gui ra ngoai lam moc doi chieu): {manifest['anchor_sha256']}")
        return 0
    ok, errors = verify_manifest(args.raw, args.manifest)
    if ok:
        print(f"VERIFY OK: {args.manifest}")
        return 0
    for err in errors:
        print(f"VERIFY FAIL: {err}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
