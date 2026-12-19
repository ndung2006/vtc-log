#!/usr/bin/env python3
"""Phân tích thư mục raw sau đợt đo GĐ0: eps, dung lượng, ước lượng phần cứng.

Đọc raw theo cấu trúc <raw>/<năm>/<tháng>/<ngày>/<nguồn>.log[.gz]
(bỏ qua *.envelope.log), đếm sự kiện theo nguồn theo giờ, tính eps trung
bình/đỉnh, byte/sự kiện, tỉ lệ nén gz đo thật trên mẫu, rồi quy đổi ra
dung lượng cần cho: log gốc nén 12 tháng, chỉ mục archives 30 ngày,
chỉ mục alerts 90 ngày. Xuất bảng markdown + CSV để đưa vào báo cáo GĐ0.

Giờ của sự kiện lấy từ dấu thời gian trong dòng log khi bóc được (ISO 8601,
date=/time= kiểu FortiGate, syslog BSD "Dec 19 12:00:00"). Dòng không bóc
được giờ vẫn được đếm vào tổng ngày và báo tỉ lệ bóc được; eps đỉnh chỉ
tính trên phần bóc được, nên là cận dưới nếu tỉ lệ bóc thấp.

Chạy:
  python3 scripts/measure_eps.py --raw-dir /data/raw-gd0 \
      --out-md gd0-bao-cao.md --out-csv gd0-eps.csv
Tham số ước lượng (đổi theo số liệu thật khi có):
  --alert-ratio   tỉ lệ sự kiện thành cảnh báo (mặc định 0.02)
  --index-factor  hệ số phình của chỉ mục so với log thô (mặc định 1.3)
  --headroom      hệ số dự phòng dung lượng (mặc định 1.5)
  --retention-raw-days / --retention-archives-days / --retention-alerts-days
"""
import argparse
import csv
import gzip
import io
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date

ISO_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
FORTIGATE_RE = re.compile(
    r'date="?(\d{4})-(\d{2})-(\d{2})"?\s+time="?(\d{2}):(\d{2}):(\d{2})"?')
BSD_RE = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(\d{2}):(\d{2}):(\d{2})\b")
MONTHS = {name: i + 1 for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
DAY_DIR_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2})/(.+)$")
GZIP_SAMPLE_BYTES = 4 * 1024 * 1024  # mẫu tối đa mỗi file để đo tỉ lệ nén


def parse_event_time(line, file_day):
    """Trả (giờ, phút) trong ngày của sự kiện, hoặc None nếu không bóc được."""
    match = FORTIGATE_RE.search(line) or ISO_RE.search(line)
    if match:
        return int(match.group(4)), int(match.group(5))
    match = BSD_RE.search(line)
    if match:
        return int(match.group(3)), int(match.group(4))
    return None


def iter_raw_files(raw_dir):
    """Liệt kê (ngày, nguồn, đường dẫn) trong raw, bỏ envelope."""
    found = []
    for root, _dirs, files in os.walk(raw_dir):
        for name in sorted(files):
            if name.endswith(".envelope.log"):
                continue
            if not (name.endswith(".log") or name.endswith(".log.gz")
                    or name.endswith(".json.gz")):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, raw_dir).replace(os.sep, "/")
            match = DAY_DIR_RE.match(rel)
            if not match:
                continue
            year, month, day, rest = match.groups()
            try:
                file_day = date(int(year), int(month), int(day))
            except ValueError:
                continue
            source = rest
            for suffix in (".log.gz", ".json.gz", ".log"):
                if source.endswith(suffix):
                    source = source[: -len(suffix)]
                    break
            source = source.replace("/", "-")  # agent/archives -> agent-archives
            found.append((file_day, source, path))
    return sorted(found)


def read_lines(path):
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            yield from fh
    else:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh


def gzip_ratio_of(path):
    """Tỉ lệ nén gz đo trên mẫu đầu file; file .gz thì lấy tỉ lệ thật."""
    if path.endswith(".gz"):
        compressed = os.path.getsize(path)
        raw_bytes = 0
        with gzip.open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                raw_bytes += len(chunk)
        return (compressed / raw_bytes) if raw_bytes else None
    with open(path, "rb") as fh:
        sample = fh.read(GZIP_SAMPLE_BYTES)
    if not sample:
        return None
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", compresslevel=6) as gz:
        gz.write(sample)
    return len(buffer.getvalue()) / len(sample)


def analyze(raw_dir, alert_ratio=0.02, index_factor=1.3, headroom=1.5,
            retention_raw_days=365, retention_archives_days=30,
            retention_alerts_days=90):
    files = iter_raw_files(raw_dir)
    sources = {}
    days = set()
    for file_day, source, path in files:
        days.add(file_day)
        stat = sources.setdefault(source, {
            "events": 0, "bytes": 0, "parsed": 0,
            "per_day": Counter(), "per_hour": Counter(),
            "per_minute": Counter(), "gzip_ratios": [],
        })
        ratio = gzip_ratio_of(path)
        if ratio:
            stat["gzip_ratios"].append(ratio)
        for line in read_lines(path):
            stat["events"] += 1
            stat["bytes"] += len(line.encode("utf-8", "replace"))
            stat["per_day"][file_day] += 1
            parsed = parse_event_time(line, file_day)
            if parsed is not None:
                hour, minute = parsed
                stat["parsed"] += 1
                stat["per_hour"][(file_day, hour)] += 1
                stat["per_minute"][(file_day, hour, minute)] += 1

    n_days = max(len(days), 1)
    rows = []
    for source in sorted(sources):
        stat = sources[source]
        events = stat["events"]
        peak_hour = max(stat["per_hour"].values(), default=0)
        peak_minute = max(stat["per_minute"].values(), default=0)
        ratio = (sum(stat["gzip_ratios"]) / len(stat["gzip_ratios"])
                 if stat["gzip_ratios"] else 0.1)
        rows.append({
            "source": source,
            "events": events,
            "bytes": stat["bytes"],
            "bytes_per_event": stat["bytes"] / events if events else 0,
            "eps_avg": events / (n_days * 86400),
            "eps_peak_hour": peak_hour / 3600,
            "eps_peak_minute": peak_minute / 60,
            "parsed_ratio": stat["parsed"] / events if events else 0,
            "gzip_ratio": ratio,
            "daily_bytes": stat["bytes"] / n_days,
        })

    total_events = sum(r["events"] for r in rows)
    total_daily_bytes = sum(r["daily_bytes"] for r in rows)
    weighted_ratio = (
        sum(r["daily_bytes"] * r["gzip_ratio"] for r in rows) / total_daily_bytes
        if total_daily_bytes else 0.1)
    estimates = {
        "raw_gz_bytes": total_daily_bytes * weighted_ratio
        * retention_raw_days * headroom,
        "archives_index_bytes": total_daily_bytes * index_factor
        * retention_archives_days * headroom,
        "alerts_index_bytes": total_daily_bytes * alert_ratio * index_factor
        * retention_alerts_days * headroom,
    }
    estimates["index_total_bytes"] = (estimates["archives_index_bytes"]
                                      + estimates["alerts_index_bytes"])
    return {
        "days": sorted(days),
        "n_days": n_days,
        "rows": rows,
        "total_events": total_events,
        "total_daily_bytes": total_daily_bytes,
        "eps_avg_total": total_events / (n_days * 86400),
        "eps_peak_hour_total": sum(r["eps_peak_hour"] for r in rows),
        "gzip_ratio_weighted": weighted_ratio,
        "estimates": estimates,
        "params": {
            "alert_ratio": alert_ratio, "index_factor": index_factor,
            "headroom": headroom, "retention_raw_days": retention_raw_days,
            "retention_archives_days": retention_archives_days,
            "retention_alerts_days": retention_alerts_days,
        },
    }


def gb(num_bytes):
    return num_bytes / (1024 ** 3)


def heap_suggestion(index_total_bytes):
    """Gợi ý heap indexer theo tổng chỉ mục nóng — heuristic, kiểm chứng GĐ1."""
    total_gb = gb(index_total_bytes)
    if total_gb < 200:
        return "4-8 GB heap (RAM máy 16-32 GB)"
    if total_gb < 600:
        return "8-16 GB heap (RAM máy 32 GB)"
    if total_gb < 1500:
        return "16-32 GB heap (RAM máy 64 GB, cân nhắc tách indexer)"
    return ">32 GB heap (cần thiết kế lại: giảm archives hoặc tách nút indexer)"


def render_markdown(result):
    p = result["params"]
    est = result["estimates"]
    lines = [
        "# Báo cáo đo log GĐ0",
        "",
        f"- Số ngày có dữ liệu: {result['n_days']}"
        + (f" ({result['days'][0]} → {result['days'][-1]})"
           if result["days"] else ""),
        f"- Tổng sự kiện: {result['total_events']:,}",
        f"- eps trung bình toàn hệ: {result['eps_avg_total']:.2f}; "
        f"tổng eps đỉnh theo giờ từng nguồn: "
        f"{result['eps_peak_hour_total']:.2f} (cận trên, các đỉnh có thể "
        "không trùng giờ)",
        f"- Log thô: {gb(result['total_daily_bytes']):.2f} GB/ngày; "
        f"tỉ lệ nén gz đo được: {result['gzip_ratio_weighted']:.3f}",
        "",
        "| Nguồn | Sự kiện | eps TB | eps đỉnh/giờ | eps đỉnh/phút | "
        "byte/sự kiện | Bóc được giờ |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in result["rows"]:
        lines.append(
            f"| {r['source']} | {r['events']:,} | {r['eps_avg']:.3f} | "
            f"{r['eps_peak_hour']:.3f} | {r['eps_peak_minute']:.2f} | "
            f"{r['bytes_per_event']:.0f} | {r['parsed_ratio'] * 100:.0f}% |")
    lines += [
        "",
        "## Ước lượng dung lượng",
        "",
        f"Tham số: tỉ lệ alert {p['alert_ratio']}, hệ số index "
        f"{p['index_factor']}, dự phòng x{p['headroom']}.",
        "",
        "| Hạng mục | Thời hạn | Dung lượng ước |",
        "|---|---|---|",
        f"| Log gốc nén gz (HDD) | {p['retention_raw_days']} ngày | "
        f"{gb(est['raw_gz_bytes']):.1f} GB |",
        f"| Chỉ mục archives (SSD) | {p['retention_archives_days']} ngày | "
        f"{gb(est['archives_index_bytes']):.1f} GB |",
        f"| Chỉ mục alerts (SSD) | {p['retention_alerts_days']} ngày | "
        f"{gb(est['alerts_index_bytes']):.1f} GB |",
        f"| **Tổng SSD chỉ mục** | | **{gb(est['index_total_bytes']):.1f} GB** |",
        "",
        f"Gợi ý RAM/heap indexer: {heap_suggestion(est['index_total_bytes'])} "
        "(heuristic theo dung lượng chỉ mục nóng, kiểm chứng khi dựng GĐ1).",
        "",
        "Lưu ý: ước lượng giả định eps đo được là đại diện (đã gồm giờ cao "
        "điểm + cuối tuần) và mọi nguồn dự kiến đã được trỏ vào. Nguồn chưa "
        "trỏ hoặc traffic log FortiGate chưa bật sẽ làm số thật cao hơn.",
        "",
    ]
    return "\n".join(lines)


def write_csv(result, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["source", "events", "eps_avg", "eps_peak_hour",
                         "eps_peak_minute", "bytes_per_event",
                         "parsed_ratio", "gzip_ratio", "daily_bytes"])
        for r in result["rows"]:
            writer.writerow([r["source"], r["events"], f"{r['eps_avg']:.4f}",
                             f"{r['eps_peak_hour']:.4f}",
                             f"{r['eps_peak_minute']:.3f}",
                             f"{r['bytes_per_event']:.1f}",
                             f"{r['parsed_ratio']:.3f}",
                             f"{r['gzip_ratio']:.3f}",
                             f"{r['daily_bytes']:.0f}"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--raw-dir", required=True,
                        help="Thư mục raw của máy thu tạm GĐ0")
    parser.add_argument("--out-md", help="Ghi báo cáo markdown ra file này")
    parser.add_argument("--out-csv", help="Ghi bảng eps theo nguồn ra CSV")
    parser.add_argument("--alert-ratio", type=float, default=0.02)
    parser.add_argument("--index-factor", type=float, default=1.3)
    parser.add_argument("--headroom", type=float, default=1.5)
    parser.add_argument("--retention-raw-days", type=int, default=365)
    parser.add_argument("--retention-archives-days", type=int, default=30)
    parser.add_argument("--retention-alerts-days", type=int, default=90)
    args = parser.parse_args(argv)

    result = analyze(
        args.raw_dir, alert_ratio=args.alert_ratio,
        index_factor=args.index_factor, headroom=args.headroom,
        retention_raw_days=args.retention_raw_days,
        retention_archives_days=args.retention_archives_days,
        retention_alerts_days=args.retention_alerts_days)
    if result["total_events"] == 0:
        print(f"Không thấy sự kiện nào trong {args.raw_dir} "
              "(kiểm tra cấu trúc <năm>/<tháng>/<ngày>/<nguồn>.log)",
              file=sys.stderr)
        return 1
    report = render_markdown(result)
    print(report)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(report)
    if args.out_csv:
        write_csv(result, args.out_csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
