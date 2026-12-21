#!/usr/bin/env python3
"""Tao dashboard GD0 tren Wazuh dashboard qua saved objects API.

Chay trong mang core: DASHBOARD_URL=http://wazuh.dashboard:5601,
INDEXER_USERNAME/PASSWORD la tai khoan dang nhap dashboard.
Idempotent: PUT ghi de cung id.
"""
import base64, json, os, sys, urllib.request

BASE = os.environ.get("DASHBOARD_URL", "http://wazuh.dashboard:5601").rstrip("/")
USER = os.environ.get("INDEXER_USERNAME", "admin")
PASS = os.environ.get("INDEXER_PASSWORD", "")

def put(kind, oid, attrs):
    req = urllib.request.Request(
        f"{BASE}/api/saved_objects/{kind}/{oid}?overwrite=true",
        data=json.dumps({"attributes": attrs}).encode(),
        headers={"Content-Type": "application/json", "osd-xsrf": "true",
                 "Authorization": "Basic " + base64.b64encode(
                     f"{USER}:{PASS}".encode()).decode()},
        method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status

def vis(title, vis_type, aggs):
    return {"title": title, "visState": json.dumps({
        "title": title, "type": vis_type, "aggs": aggs,
        "params": {"type": vis_type, "addLegend": True,
                   "addTooltip": True}}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "index": "wazuh-archives", "query": {"language": "kuery",
            "query": ""}, "filter": []})}}

COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric",
         "params": {}}
VIZ = [
    ("gd0-eps-theo-nguon", vis("GD0 su kien theo nguon", "histogram", [
        COUNT,
        {"id": "2", "enabled": True, "type": "date_histogram",
         "schema": "segment", "params": {"field": "@timestamp",
         "interval": "h", "min_doc_count": 0}}])),
    ("gd0-theo-device", vis("GD0 su kien theo device", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "data.vtc.device_id", "size": 10,
                    "order": "desc", "orderBy": "1"}}])),
    ("gd0-theo-agent", vis("GD0 su kien theo agent", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "agent.name", "size": 10,
                    "order": "desc", "orderBy": "1"}}])),
]

def main():
    panels = []
    for i, (oid, attrs) in enumerate(VIZ):
        print(oid, put("visualization", oid, attrs))
        panels.append({"version": "2.19.0", "type": "visualization",
                       "id": oid, "gridData": {"x": (i % 2) * 24,
                       "y": (i // 2) * 15, "w": 24, "h": 15,
                       "i": str(i + 1)}})
    dash = {"title": "GD0 do log VTC",
            "description": "EPS theo nguon/gio, su kien theo device/agent",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True,
                                       "hidePanelTitles": False}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"language": "kuery", "query": ""},
                "filter": []})}}
    print("dashboard", put("dashboard", "gd0-do-log-vtc", dash))
    return 0

if __name__ == "__main__":
    sys.exit(main())
