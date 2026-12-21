#!/usr/bin/env python3
"""Bao cao so lieu GD0 tu wazuh-archives-* (chay trong mang core).

Tra loi: eps theo nguon/gio + gio cao diem, so su kien/ngay theo nguon,
khoang im lang dai nhat (bucket 5 phut trong), ti le khong tach duoc
truong (thieu data.vtc.device_id va agent), do lech gio received_at
so voi @timestamp. Bien moi truong INDEXER_URL/USERNAME/PASSWORD.
"""
import base64, json, os, ssl, sys, urllib.request
from datetime import datetime, timezone

BASE = os.environ.get("INDEXER_URL", "https://wazuh.indexer:9200").rstrip("/")
USER = os.environ.get("INDEXER_USERNAME", "admin")
PASS = os.environ.get("INDEXER_PASSWORD", "")
CTX = ssl._create_unverified_context()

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

def main():
    days = int(os.environ.get("GD0_DAYS", "7"))
    rng = {"range": {"@timestamp": {"gte": f"now-{days}d"}}}
    agg = search({"size": 0, "query": rng, "aggs": {
        "devices": {"terms": {"field": "data.vtc.device_id", "size": 50}},
        "agents": {"terms": {"field": "agent.name", "size": 50}},
        "per_hour": {"date_histogram": {"field": "@timestamp",
                     "calendar_interval": "hour", "min_doc_count": 0}},
        "per_day_device": {"date_histogram": {"field": "@timestamp",
            "calendar_interval": "day"}, "aggs": {"devices": {
            "terms": {"field": "data.vtc.device_id", "size": 50}}}},
        "no_device": {"filter": {"bool": {"must_not": [
            {"exists": {"field": "data.vtc.device_id"}},
            {"exists": {"field": "agent.name"}}]}}},
        "total": {"value_count": {"field": "@timestamp"}},
    }})["aggregations"]
    print(f"== GD0 {days} ngay, tong su kien archives: "
          f"{agg['total']['value']}")
    print("-- Su kien theo nguon (device_id / agent):")
    for b in agg["devices"]["buckets"]:
        print(f"   {b['key']}: {b['doc_count']}")
    for b in agg["agents"]["buckets"]:
        print(f"   agent {b['key']}: {b['doc_count']}")
    hours = agg["per_hour"]["buckets"]
    if hours:
        peak = max(hours, key=lambda b: b["doc_count"])
        print(f"-- Gio cao diem: {peak['key_as_string']} "
              f"{peak['doc_count']} su kien/gio "
              f"({peak['doc_count']/3600:.1f} eps)")
    print("-- Su kien moi ngay theo nguon:")
    for d in agg["per_day_device"]["buckets"]:
        parts = ", ".join(f"{b['key']}={b['doc_count']}"
                          for b in d["devices"]["buckets"])
        print(f"   {d['key_as_string'][:10]}: {parts}")
    total = agg["total"]["value"] or 1
    print(f"-- Khong tach duoc nguon: {agg['no_device']['doc_count']} "
          f"({100*agg['no_device']['doc_count']/total:.2f}%)")
    # Im lang: bucket 5 phut theo tung device
    for b in agg["devices"]["buckets"]:
        dev = b["key"]
        hist = search({"size": 0, "query": {"bool": {"must": [rng,
            {"term": {"data.vtc.device_id": dev}}]}}, "aggs": {
            "h": {"date_histogram": {"field": "@timestamp",
                  "fixed_interval": "5m", "min_doc_count": 0}}}})
        buckets = hist["aggregations"]["h"]["buckets"]
        longest = run = 0
        for bk in buckets:
            run = run + 1 if bk["doc_count"] == 0 else 0
            longest = max(longest, run)
        print(f"-- Im lang dai nhat {dev}: {longest*5} phut")
    # Lech gio: mau 200 doc co received_at
    sample = search({"size": 200, "query": {"bool": {"must": [rng,
        {"exists": {"field": "data.vtc.received_at"}}]}},
        "_source": ["@timestamp", "data.vtc.received_at",
                    "data.vtc.device_id"]})
    skews = []
    for h in sample["hits"]["hits"]:
        s = h["_source"]
        try:
            t1 = datetime.fromisoformat(s["@timestamp"].replace("Z", "+00:00"))
            t2 = datetime.fromisoformat(
                s["data"]["vtc"]["received_at"].replace("Z", "+00:00"))
            skews.append(abs((t1 - t2).total_seconds()))
        except Exception:
            pass
    if skews:
        print(f"-- Lech gio |@timestamp-received_at| mau {len(skews)}: "
              f"max {max(skews):.0f}s, trung binh {sum(skews)/len(skews):.1f}s")
    return 0

if __name__ == "__main__":
    sys.exit(main())
