#!/usr/bin/env python3
"""Watchdog luật 11 (nguồn im lặng) + luật 12 (ổ đĩa đầy) — K9 tự giám sát.

Đọc inventory/thiet-bi.csv: mỗi nguồn có ngưỡng im lặng riêng
(cột nguong_im_lang_phut, lấy từ baseline GĐ0). Nguồn được giám sát khi
trang_thai = dang-thu và ngưỡng > 0 (ngưỡng 0 = không giám sát trực tiếp,
ví dụ máy XP/2003 thu qua phía mạng). Dùng --all để giám sát cả nguồn
chua-thu khi thử nghiệm.

Độ tươi của nguồn đo bằng thời gian sửa đổi (mtime) của file raw mới nhất
<raw>/<năm>/<tháng>/<ngày>/<device_id>.log[.gz]. Nguồn agent không có file
raw riêng: dùng độ tươi của archives agent đã đóng gói
<raw>/agent/<năm>/<tháng>/<ngày>/archives.json.gz làm chỉ dấu phụ — giám sát
chính cho agent là trạng thái disconnected của Wazuh, watchdog này chỉ bắt
trường hợp toàn bộ đường agent/archives đứng.

Chống spam: file trạng thái JSON ghi trạng thái từng nguồn/ổ đĩa; chỉ sinh
cảnh báo khi chuyển sang xấu (firing) và một tin khi hồi phục (recovered).
Cảnh báo xuất JSONL ra stdout và/hoặc file --out, tùy chọn POST sang
alert-relay (--relay-url) để gửi Telegram. Trường detail chỉ dùng nội bộ,
alert-relay sẽ lọc bỏ trước khi gửi ra ngoài.

Chạy định kỳ 5 phút (cron trong container integrity, xem
config/integrity/crontab):
  python3 watchdog.py --inventory /opt/vtc-log/inventory/thiet-bi.csv \
      --raw-dir /raw --state-file /manifest/watchdog-state.json \
      --paths /raw,/index --relay-url http://alert-relay:8080/alert
"""
import argparse
import csv
import json
import os
import shutil
import sys
import urllib.request
from datetime import datetime, timezone

RULE_SILENT = (100011, "Nguon log im lang")
RULE_DISK = (100012, "O log day")


def load_inventory(path):
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    sources = []
    for row in rows:
        try:
            threshold = int(row.get("nguong_im_lang_phut") or 0)
        except ValueError:
            threshold = 0
        sources.append({
            "device_id": (row.get("device_id") or "").strip(),
            "ten": (row.get("ten") or "").strip(),
            "cach_thu": (row.get("cach_thu") or "").strip(),
            "nguong_im_lang_phut": threshold,
            "trang_thai": (row.get("trang_thai") or "").strip(),
        })
    return [s for s in sources if s["device_id"]]


def latest_mtime(raw_dir, device_id, cach_thu=""):
    """mtime mới nhất của file raw thuộc nguồn; None nếu chưa từng có log."""
    newest = None
    names = {f"{device_id}.log", f"{device_id}.log.gz"}
    if cach_thu == "agent":
        names.add("archives.json.gz")
    for dirpath, _dirnames, filenames in os.walk(raw_dir):
        for name in filenames:
            if name not in names:
                continue
            if name == "archives.json.gz" and f"{os.sep}agent{os.sep}" not in dirpath + os.sep:
                continue
            mtime = os.path.getmtime(os.path.join(dirpath, name))
            if newest is None or mtime > newest:
                newest = mtime
    return newest


def check_sources(sources, raw_dir, now, include_not_collecting=False):
    """Trả dict device_id -> {silent, minutes_silent, threshold}."""
    results = {}
    for src in sources:
        if src["nguong_im_lang_phut"] <= 0:
            continue
        if not src["trang_thai"].startswith("dang-thu") and not include_not_collecting:
            continue
        raw_id = {"proview-7100": "headend"}.get(src["device_id"], src["device_id"])
        mtime = latest_mtime(raw_dir, raw_id, src["cach_thu"])
        if mtime is None:
            minutes = None
            silent = True
        else:
            minutes = (now.timestamp() - mtime) / 60.0
            silent = minutes > src["nguong_im_lang_phut"]
        results[src["device_id"]] = {
            "ten": src["ten"],
            "silent": silent,
            "minutes_silent": None if minutes is None else round(minutes, 1),
            "threshold_minutes": src["nguong_im_lang_phut"],
            "never_seen": mtime is None,
        }
    return results


def check_disks(paths, warn_percent=80.0, critical_percent=90.0, usage_fn=None):
    """Trả dict path -> {percent, level} với level ok|warn|critical."""
    usage_fn = usage_fn or shutil.disk_usage
    results = {}
    for path in paths:
        usage = usage_fn(path)
        percent = usage.used * 100.0 / usage.total if usage.total else 0.0
        if percent >= critical_percent:
            level = "critical"
        elif percent >= warn_percent:
            level = "warn"
        else:
            level = "ok"
        results[path] = {"percent": round(percent, 1), "level": level}
    return results


def _alert(rule, level, device_id, device_name, status, now, detail):
    return {
        "rule_id": rule[0],
        "rule_name": rule[1],
        "level": level,
        "device_id": device_id,
        "device": device_name,
        "status": status,
        "time": now.isoformat(),
        "detail": detail,
    }


def transition_alerts(source_results, disk_results, state, now):
    """So trạng thái hiện tại với state cũ, sinh cảnh báo chuyển trạng thái.

    Cập nhật state tại chỗ. Chỉ báo khi ok->xấu (firing), xấu->ok
    (recovered), hoặc mức đĩa leo thang warn->critical.
    """
    alerts = []
    for device_id, res in sorted(source_results.items()):
        key = f"source:{device_id}"
        was = state.get(key, {}).get("state", "ok")
        current = "alert" if res["silent"] else "ok"
        if current == "alert" and was != "alert":
            alerts.append(_alert(
                RULE_SILENT, "Trung binh", device_id, res["ten"] or device_id,
                "firing", now,
                {"minutes_silent": res["minutes_silent"],
                 "threshold_minutes": res["threshold_minutes"],
                 "never_seen": res["never_seen"]}))
        elif current == "ok" and was == "alert":
            alerts.append(_alert(
                RULE_SILENT, "Trung binh", device_id, res["ten"] or device_id,
                "recovered", now, {"minutes_silent": res["minutes_silent"]}))
        state[key] = {"state": current, "since": now.isoformat()}
    for path, res in sorted(disk_results.items()):
        key = f"disk:{path}"
        was = state.get(key, {}).get("state", "ok")
        current = res["level"]
        rank = {"ok": 0, "warn": 1, "critical": 2}
        if rank[current] > rank.get(was, 0):
            level = "Cao" if current == "critical" else "Trung binh"
            alerts.append(_alert(
                RULE_DISK, level, path, f"o dia {path}", "firing", now,
                {"percent": res["percent"]}))
        elif current == "ok" and was != "ok":
            alerts.append(_alert(
                RULE_DISK, "Trung binh", path, f"o dia {path}",
                "recovered", now, {"percent": res["percent"]}))
        state[key] = {"state": current, "since": now.isoformat()}
    return alerts


def load_state(path):
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def save_state(path, state):
    if not path:
        return
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def run_watchdog(inventory_path, raw_dir, state_file=None, disk_paths=(),
                 now=None, include_not_collecting=False, usage_fn=None):
    now = now or datetime.now(timezone.utc)
    sources = load_inventory(inventory_path)
    source_results = check_sources(sources, raw_dir, now, include_not_collecting)
    disk_results = check_disks(list(disk_paths), usage_fn=usage_fn)
    state = load_state(state_file)
    alerts = transition_alerts(source_results, disk_results, state, now)
    save_state(state_file, state)
    return alerts


def post_alerts(alerts, relay_url, secret=""):
    sent = 0
    for alert in alerts:
        request = urllib.request.Request(
            relay_url,
            data=json.dumps(alert).encode(),
            headers={"Content-Type": "application/json",
                     **({"X-Relay-Token": secret} if secret else {})},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status in (200, 202):
                sent += 1
    return sent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--state-file", default="")
    parser.add_argument("--paths", default="",
                        help="danh sách đường dẫn kiểm tra đĩa, cách nhau dấu phẩy")
    parser.add_argument("--now", default="",
                        help="ISO 8601, chỉ để test; mặc định giờ hiện tại")
    parser.add_argument("--all", action="store_true",
                        help="giám sát cả nguồn chua-thu")
    parser.add_argument("--out", default="", help="file JSONL ghi thêm cảnh báo")
    parser.add_argument("--relay-url", default="",
                        help="POST cảnh báo sang alert-relay, vd http://alert-relay:8080/alert")
    args = parser.parse_args(argv)

    now = (datetime.fromisoformat(args.now) if args.now
           else datetime.now(timezone.utc))
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    disk_paths = [p.strip() for p in args.paths.split(",") if p.strip()]
    alerts = run_watchdog(args.inventory, args.raw_dir, args.state_file or None,
                          disk_paths, now=now,
                          include_not_collecting=args.all)
    lines = [json.dumps(a, ensure_ascii=False) for a in alerts]
    for line in lines:
        print(line)
    if args.out and lines:
        with open(args.out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    if args.relay_url and alerts:
        post_alerts(alerts, args.relay_url,
                    os.environ.get("RELAY_SHARED_SECRET", ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
