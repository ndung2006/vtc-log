#!/usr/bin/env python3
"""Bao cao so lieu GD0 tu wazuh-archives-* (chay trong mang core).

Tra loi 5 cau GD0: eps theo nguon/gio + gio cao diem tung nguon,
su kien + dung luong raw moi ngay tung nguon, khoang im lang dai
nhat tung nguon (device + agent), ti le syslog khong tach duoc
device_id, lech gio thiet bi (FortiGate date/time, gia dinh ICT)
so voi gio nhan; do tre pipeline bao rieng, khong goi la lech gio.
Bien moi truong INDEXER_URL/USERNAME/PASSWORD, GD0_DAYS, RAW_DIR.
"""
import base64, json, os, ssl, sys, urllib.request
from datetime import datetime, timedelta, timezone

BASE = os.environ.get("INDEXER_URL", "https://wazuh.indexer:9200").rstrip("/")
USER = os.environ.get("INDEXER_USERNAME", "admin")
PASS = os.environ.get("INDEXER_PASSWORD", "")
RAW_DIR = os.environ.get("RAW_DIR", "/raw")
CTX = ssl._create_unverified_context()
MANAGER = "wazuh.manager"  # agent cua moi log syslog, khong phai nguon


def search(body):
    req = urllib.request.Request(
        f"{BASE}/wazuh-archives-*/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Basic " + base64.b64encode(
                     f"{USER}:{PASS}".encode()).decode()},
        method="POST")
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        return json.loads(r.read())


def longest_silence_minutes(buckets, bucket_minutes=5):
    longest = run = 0
    for bk in buckets:
        run = run + 1 if bk["doc_count"] == 0 else 0
        longest = max(longest, run)
    return longest * bucket_minutes


def raw_volume(days, now):
    """Dung luong raw theo ngay/nguon: /raw/<nam>/<thang>/<ngay>/<dev>.log*"""
    out = {}
    for i in range(days):
        day = (now - timedelta(days=i)).date()
        folder = os.path.join(RAW_DIR, f"{day:%Y}", f"{day:%m}", f"{day:%d}")
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if os.path.isfile(path):
                dev = name.split(".log")[0]
                out.setdefault(f"{day}", {})[dev] = \
                    out.setdefault(f"{day}", {}).get(dev, 0) + os.path.getsize(path)
    return out


def main():
    days = int(os.environ.get("GD0_DAYS", "7"))
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    rng = {"range": {"@timestamp": {"gte": os.environ.get("GD0_SINCE", f"now-{days}d")}}}  # GD0_SINCE=ISO Z, vd sau moc decoder
    agg = search({"size": 0, "query": rng, "aggs": {
        "devices": {"terms": {"field": "data.vtc.device_id", "size": 50}},
        "agents": {"filter": {"bool": {"must_not": [
            {"term": {"agent.name": MANAGER}}]}},
            "aggs": {"names": {"terms": {"field": "agent.name", "size": 50}}}},
        "syslog_total": {"filter": {"term": {"agent.name": MANAGER}}},
        "syslog_no_device": {"filter": {"bool": {
            "must": [{"term": {"agent.name": MANAGER}}],
            "must_not": [{"exists": {"field": "data.vtc.device_id"}}]}}},
        "per_hour_device": {"date_histogram": {"field": "@timestamp",
            "calendar_interval": "hour", "min_doc_count": 0},
            "aggs": {"devices": {"terms": {
                "field": "data.vtc.device_id", "size": 50}}}},
        "per_day_device": {"date_histogram": {"field": "@timestamp",
            "calendar_interval": "day"}, "aggs": {"devices": {
            "terms": {"field": "data.vtc.device_id", "size": 50}}}},
        "total": {"value_count": {"field": "@timestamp"}},
    }})["aggregations"]
    print(f"== GD0 {days} ngay, tong su kien archives: "
          f"{agg['total']['value']} (gom backlog truoc decoder neu co)")
    print("-- Su kien theo nguon syslog (device_id):")
    for b in agg["devices"]["buckets"]:
        print(f"   {b['key']}: {b['doc_count']}")
    print("-- Su kien theo agent (khong tinh wazuh.manager):")
    for b in agg["agents"]["names"]["buckets"]:
        print(f"   agent {b['key']}: {b['doc_count']}")
    peak_by_dev, peak_total = {}, (None, 0)
    for h in agg["per_hour_device"]["buckets"]:
        hour_total = 0
        for b in h["devices"]["buckets"]:
            hour_total += b["doc_count"]
            if b["doc_count"] > peak_by_dev.get(b["key"], (None, 0))[1]:
                peak_by_dev[b["key"]] = (h["key_as_string"], b["doc_count"])
        if hour_total > peak_total[1]:
            peak_total = (h["key_as_string"], hour_total)
    for dev, (hour, count) in sorted(peak_by_dev.items()):
        print(f"-- Cao diem {dev}: {hour} {count} su kien/gio "
              f"({count/3600:.1f} eps)")
    if peak_total[0]:
        print(f"-- Cao diem tong nguon da tach device: {peak_total[0]} "
              f"{peak_total[1]} su kien/gio ({peak_total[1]/3600:.1f} eps)")
    print("-- Su kien moi ngay theo nguon:")
    for d in agg["per_day_device"]["buckets"]:
        parts = ", ".join(f"{b['key']}={b['doc_count']}"
                          for b in d["devices"]["buckets"])
        print(f"   {d['key_as_string'][:10]}: {parts}")
    vol = raw_volume(days, now)
    if vol:
        print("-- Dung luong raw moi ngay theo nguon (MB):")
        for day in sorted(vol):
            parts = ", ".join(f"{dev}={size/1e6:.1f}"
                              for dev, size in sorted(vol[day].items()))
            print(f"   {day}: {parts}")
    else:
        print(f"-- Dung luong raw: khong thay {RAW_DIR} (chay trong integrity)")
    syslog_total = agg["syslog_total"]["doc_count"] or 1
    no_dev = agg["syslog_no_device"]["doc_count"]
    print(f"-- Syslog khong tach duoc device_id: {no_dev}/{syslog_total} "
          f"({100*no_dev/syslog_total:.2f}%; gom backlog truoc khi co decoder)")
    bounds = {"min": os.environ.get("GD0_SINCE", since.strftime("%Y-%m-%dT%H:%M:%SZ")),
              "max": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    sources = [(b["key"], {"term": {"data.vtc.device_id": b["key"]}})
               for b in agg["devices"]["buckets"]]
    sources += [(f"agent {b['key']}", {"term": {"agent.name": b["key"]}})
                for b in agg["agents"]["names"]["buckets"]]
    for name, term in sources:
        hist = search({"size": 0, "query": {"bool": {"must": [rng, term]}},
            "aggs": {"h": {"date_histogram": {"field": "@timestamp",
                "fixed_interval": "5m", "min_doc_count": 0,
                "extended_bounds": bounds}}}})
        buckets = hist["aggregations"]["h"]["buckets"]
        while buckets and buckets[0]["doc_count"] == 0:
            buckets = buckets[1:]
        print(f"-- Im lang dai nhat {name}: "
              f"{longest_silence_minutes(buckets)} phut "
              f"(bucket 5 phut, tinh ca hai dau cua so)")
    sample = search({"size": 200, "query": {"bool": {"must": [rng,
        {"exists": {"field": "data.vtc.received_at"}},
        {"term": {"data.vtc.device_id": "fortigate-100d"}}]}},
        "_source": ["@timestamp", "data.vtc.received_at",
                    "data.vtc.device_id", "data.date", "data.time", "full_log"]})
    delays, skews = [], []
    ict = timezone(timedelta(hours=7))
    for h in sample["hits"]["hits"]:
        s = h["_source"]
        try:
            t_idx = datetime.fromisoformat(s["@timestamp"].replace("Z", "+00:00"))
            t_recv = datetime.fromisoformat(
                s["data"]["vtc"]["received_at"].replace("Z", "+00:00"))
            delays.append(abs((t_idx - t_recv).total_seconds()))
            d = s.get("data", {})
            if not (d.get("date") and d.get("time")):
                import re
                m = re.search(r"date=(\d{4}-\d{2}-\d{2}) time=(\d{2}:\d{2}:\d{2})",
                              s.get("full_log", ""))
                if m:
                    d = {"date": m.group(1), "time": m.group(2)}
            if d.get("date") and d.get("time"):
                t_dev = datetime.fromisoformat(
                    f"{d['date']}T{d['time']}").replace(tzinfo=ict)
                skews.append((t_dev - t_recv).total_seconds())
        except Exception:
            pass
    if delays:
        print(f"-- Do tre pipeline |@timestamp-received_at| mau {len(delays)}: "
              f"max {max(delays):.0f}s, trung binh {sum(delays)/len(delays):.1f}s")
    if skews:
        print(f"-- Lech gio thiet bi FortiGate (date/time gia dinh ICT) - gio nhan, "
              f"mau {len(skews)}: trung binh {sum(skews)/len(skews):+.1f}s, "
              f"max tuyet doi {max(abs(x) for x in skews):.0f}s")
    else:
        print("-- Lech gio thiet bi: mau khong co date/time thiet bi, chua do duoc")
    return 0


if __name__ == "__main__":
    sys.exit(main())
