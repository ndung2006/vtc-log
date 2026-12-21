#!/usr/bin/env python3
"""Tao dashboard GD0 tren Wazuh dashboard qua saved objects API.

Chay trong mang core: DASHBOARD_URL=http://wazuh.dashboard:5601,
INDEXER_USERNAME/PASSWORD la tai khoan dang nhap dashboard.
Idempotent: POST overwrite cung id, chay lai ghi de ban cu.
Panel: eps/gio tach theo device, ti trong device, ti trong agent
(khong tinh wazuh.manager - agent cua moi log syslog), bang su kien
moi ngay theo device, metric syslog khong tach duoc device_id.
Im lang dai nhat / dung luong raw / lech gio nam o gd0-report.py.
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


def vis(title, vis_type, aggs, query=""):
    return {"title": title, "visState": json.dumps({
        "title": title, "type": vis_type, "aggs": aggs,
        "params": {"type": vis_type, "addLegend": True,
                   "addTooltip": True}}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "index": "wazuh-archives", "query": {"language": "kuery",
            "query": query}, "filter": []})}}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric",
         "params": {}}
DEVICE_TERMS = {"id": "3", "enabled": True, "type": "terms",
                "schema": "group",
                "params": {"field": "data.vtc.device_id", "size": 10,
                           "order": "desc", "orderBy": "1"}}
VIZ = [
    ("gd0-eps-theo-nguon", vis("GD0 su kien/gio theo device", "histogram", [
        COUNT,
        {"id": "2", "enabled": True, "type": "date_histogram",
         "schema": "segment", "params": {"field": "@timestamp",
         "interval": "h", "min_doc_count": 0}},
        DEVICE_TERMS], query="data.vtc.device_id: *")),
    ("gd0-theo-device", vis("GD0 su kien theo device", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "data.vtc.device_id", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="data.vtc.device_id: *")),
    ("gd0-theo-agent", vis("GD0 su kien theo agent (tru manager)", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "agent.name", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="not agent.name: wazuh.manager")),
    ("gd0-moi-ngay-device", vis("GD0 su kien moi ngay theo device", "table", [
        COUNT,
        {"id": "2", "enabled": True, "type": "date_histogram",
         "schema": "segment", "params": {"field": "@timestamp",
         "interval": "d", "min_doc_count": 0}},
        {"id": "3", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "data.vtc.device_id", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="data.vtc.device_id: *")),
    ("gd0-syslog-khong-device",
     vis("GD0 syslog khong tach duoc device_id", "metric", [COUNT],
         query="agent.name: wazuh.manager and not data.vtc.device_id: *")),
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
            "description": "EPS/gio theo device, su kien theo device/agent, "
                           "moi ngay theo device, syslog thieu device_id",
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
