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


def delete(kind, oid):
    req = urllib.request.Request(
        f"{BASE}/api/saved_objects/{kind}/{oid}",
        headers={"osd-xsrf": "true",
                 "Authorization": "Basic " + base64.b64encode(
                     f"{USER}:{PASS}".encode()).decode()},
        method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except Exception as e:
        return getattr(e, "code", str(e))


def put(kind, oid, attrs):
    if kind == "dashboard":
        print("delete", oid, delete(kind, oid))
    req = urllib.request.Request(
        f"{BASE}/api/saved_objects/{kind}/{oid}?overwrite=true",
        data=json.dumps({"attributes": attrs,
            "references": ([{"id": "wazuh-archives", "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                             "type": "index-pattern"}] if kind == "visualization"
                           else attrs.pop("_refs", []))}).encode(),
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
                "params": {"field": "data.vtc.device_id.keyword", "size": 10,
                           "order": "desc", "orderBy": "1"}}
VIZ = [
    ("gd0-eps-theo-nguon", vis("GĐ0 sự kiện/giờ theo thiết bị", "histogram", [
        COUNT,
        {"id": "2", "enabled": True, "type": "date_histogram",
         "schema": "segment", "params": {"field": "@timestamp",
         "interval": "h", "min_doc_count": 0}},
        DEVICE_TERMS], query="data.vtc.device_id: *")),
    ("gd0-theo-device", vis("GĐ0 sự kiện theo thiết bị", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "data.vtc.device_id.keyword", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="data.vtc.device_id: *")),
    ("gd0-theo-agent", vis("GĐ0 sự kiện theo agent (trừ manager)", "pie", [
        COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "agent.name.keyword", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="not agent.name: wazuh.manager")),
    ("gd0-moi-ngay-device", vis("GĐ0 sự kiện mỗi ngày theo thiết bị", "table", [
        COUNT,
        {"id": "2", "enabled": True, "type": "date_histogram",
         "schema": "segment", "params": {"field": "@timestamp",
         "interval": "d", "min_doc_count": 0}},
        {"id": "3", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": "data.vtc.device_id.keyword", "size": 10,
                    "order": "desc", "orderBy": "1"}}],
        query="data.vtc.device_id: *")),
    ("gd0-syslog-khong-device",
     vis("GĐ0 syslog không tách được device_id", "metric", [COUNT],
         query="agent.name: wazuh.manager and not data.vtc.device_id: *")),
]


def panel_by_value(attrs, i):
    vs = json.loads(attrs["visState"])
    ss = json.loads(attrs["kibanaSavedObjectMeta"]["searchSourceJSON"])
    panel_index = str(i + 1)
    # Dinh dang savedVis by-value cua OpenSearch Dashboards:
    # aggs nam trong data.aggs (khong phai savedVis.aggs), kem id/uiState.
    # panelIndex phai khop gridData.i, thieu truong nay dashboard trang.
    saved = {"id": "", "title": attrs["title"], "description": "",
             "type": vs["type"], "params": vs.get("params", {}),
             "uiState": {},
             "data": {"aggs": vs.get("aggs", []),
                      "searchSource": {
                          "index": "wazuh-archives",
                          "indexRefName": (
                              f"{panel_index}:embeddableConfig.savedVis"
                              ".data.searchSource.index"),
                          "query": ss.get("query",
                                          {"language": "kuery", "query": ""}),
                          "filter": ss.get("filter", [])}}}
    return {"version": "2.19.7", "type": "visualization",
            "panelIndex": panel_index,
            "title": attrs["title"],
            "embeddableConfig": {"savedVis": saved},
            "gridData": {"x": (i % 2) * 24, "y": (i // 2) * 15,
                         "w": 24, "h": 15, "i": panel_index}}

def panel_refs(viz_list):
    return [{"id": "wazuh-archives",
             "name": (f"{i + 1}:embeddableConfig.savedVis"
                      ".data.searchSource.index"),
             "type": "index-pattern"} for i in range(len(viz_list))]


def main():
    panels = []
    for i, (oid, attrs) in enumerate(VIZ):
        print(oid, put("visualization", oid, attrs))
        panels.append(panel_by_value(attrs, i))
    dash = {"title": "GĐ0 đo log VTC",
            "description": "EPS/gio theo device, su kien theo device/agent, "
                           "moi ngay theo device, syslog thieu device_id",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True,
                                       "hidePanelTitles": False}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"language": "kuery", "query": ""},
                "filter": []})}}
    dash["_refs"] = panel_refs(VIZ)
    print("dashboard", put("dashboard", "gd0-do-log-vtc", dash))
    create_subsystems()
    return 0



# --- Phan he SIEM: dashboard rieng tung phan he ---
def terms_vis(title, field, query=""):
    return vis(title, "pie", [COUNT,
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": field, "size": 10, "order": "desc",
                    "orderBy": "1"}}], query=query)

def metric_vis(title, query=""):
    return vis(title, "metric", [COUNT], query=query)


def avg_terms_vis(title, avg_field, terms_field, query=""):
    return vis(title, "horizontal_bar", [
        {"id": "1", "enabled": True, "type": "avg", "schema": "metric",
         "params": {"field": avg_field}},
        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
         "params": {"field": terms_field, "size": 15, "order": "desc",
                    "orderBy": "1"}}], query=query)

SUBSYSTEMS = [
    ("vtc-an-ninh-mang", "VTC An ninh mạng (FortiGate)", [
        ("net-action", terms_vis("Hành động FortiGate", "data.action.keyword",
         "data.vtc.device_id: fortigate-100d")),
        ("net-srcip", terms_vis("IP nguồn nhiều nhất", "data.srcip.keyword",
         "data.vtc.device_id: fortigate-100d")),
        ("net-dstport", terms_vis("Cổng đích nhiều nhất", "data.dstport.keyword",
         "data.vtc.device_id: fortigate-100d")),
        ("net-login-fail", metric_vis("Đăng nhập thất bại",
         'rule.groups: authentication_failed')),
    ]),
    ("vtc-xac-thuc", "VTC Xác thực và tài khoản", [
        ("auth-user", terms_vis("Tài khoản bị thử nhiều nhất", "data.dstuser.keyword")),
        ("auth-rule", terms_vis("Sự kiện xác thực", "rule.description.keyword",
         'rule.groups: authentication_failed or rule.groups: authentication_success')),
    ]),
    ("vtc-endpoint", "VTC Endpoint (agent máy chủ)", [
        ("ep-agent", terms_vis("Sự kiện theo agent", "agent.name.keyword",
         "not agent.name: wazuh.manager")),
        ("ep-rule", terms_vis("Cảnh báo endpoint nhiều nhất",
         "rule.description.keyword", "not agent.name: wazuh.manager")),
        ("ep-level", terms_vis("Mức cảnh báo", "rule.level",
         "not agent.name: wazuh.manager")),
    ]),
    ("vtc-headend", "VTC Headend", [
        ("bc-host", terms_vis("Trap theo máy ProView", "data.headend.host.keyword",
         "data.vtc.device_id: headend")),
        ("bc-count", metric_vis("Tổng trap headend",
         "data.vtc.device_id: headend")),
        ("bc-severity", terms_vis("Alarm theo mức độ",
         "data.headend.severity.keyword", "data.vtc.device_id: headend")),
        ("bc-desc", terms_vis("Alarm nhiều nhất",
         "data.headend.description.keyword", "data.vtc.device_id: headend")),
    ]),
    ("vtc-uplink", "VTC Uplink", [
        ("up-host", terms_vis("Trap/log theo thiết bị uplink", "data.headend.host.keyword",
         "data.vtc.device_id: uplink")),
        ("up-count", metric_vis("Tổng sự kiện uplink",
         "data.vtc.device_id: uplink")),
        ("up-decoder", terms_vis("Sự kiện uplink theo decoder", "decoder.name.keyword",
         "data.vtc.device_id: uplink")),
    ]),
    ("vtc-switch", "VTC Switch (Cisco)", [
        ("sw-count", metric_vis("Tổng log switch",
         "data.vtc.device_id: cisco-network")),
        ("sw-config", metric_vis("Sự kiện cấu hình switch",
         "data.vtc.device_id: cisco-network AND full_log: CONFIG_I")),
        ("sw-link", metric_vis("Sự kiện link up/down",
         "data.vtc.device_id: cisco-network AND (full_log: LINK OR full_log: LINEPROTO)")),
        ("sw-bw-in", avg_terms_vis("Băng thông vào trung bình Mbps theo cổng",
         "data.switch.in_mbps", "data.switch.if.keyword",
         "data.vtc.device_id: cisco-network")),
        ("sw-bw-out", avg_terms_vis("Băng thông ra trung bình Mbps theo cổng",
         "data.switch.out_mbps", "data.switch.if.keyword",
         "data.vtc.device_id: cisco-network")),
        ("sw-decoder", terms_vis("Log switch theo decoder", "decoder.name.keyword",
         "data.vtc.device_id: cisco-network")),
    ]),
    ("vtc-switch-99-bw", "VTC Switch .99 - Băng thông", [
        ("sw99-bw-in", avg_terms_vis("Vào trung bình Mbps theo cổng",
         "data.switch.in_mbps", "data.switch.if.keyword",
         "data.switch.host: 192.168.20.99")),
        ("sw99-bw-out", avg_terms_vis("Ra trung bình Mbps theo cổng",
         "data.switch.out_mbps", "data.switch.if.keyword",
         "data.switch.host: 192.168.20.99")),
        ("sw99-count", metric_vis("Mẫu poll băng thông",
         "data.switch.host: 192.168.20.99")),
    ]),
    ("vtc-firewall-bw", "VTC Firewall - Băng thông", [
        ("fw-bw-in", avg_terms_vis("Vào trung bình Mbps theo cổng",
         "data.switch.in_mbps", "data.switch.if.keyword",
         "data.switch.host: 192.168.90.1")),
        ("fw-bw-out", avg_terms_vis("Ra trung bình Mbps theo cổng",
         "data.switch.out_mbps", "data.switch.if.keyword",
         "data.switch.host: 192.168.90.1")),
        ("fw-count", metric_vis("Mẫu poll băng thông firewall",
         "data.switch.host: 192.168.90.1")),
    ]),
    ("vtc-he-thong", "VTC Sức khỏe hệ thống log", [
        ("sys-decoder", terms_vis("Sự kiện theo decoder", "decoder.name.keyword")),
        ("sys-nodevice", metric_vis("Syslog không tách được device_id",
         "agent.name: wazuh.manager and not data.vtc.device_id: *")),
        ("sys-device", terms_vis("Sự kiện theo thiết bị",
         "data.vtc.device_id.keyword", "data.vtc.device_id: *")),
    ]),
]

def create_subsystems():
    print("delete vtc-phat-song", delete("dashboard", "vtc-phat-song"))
    for dash_id, title, viz_list in SUBSYSTEMS:
        panels = []
        for i, (oid, attrs) in enumerate(viz_list):
            print(oid, put("visualization", oid, attrs))
            panels.append(panel_by_value(attrs, i))
        dash = {"title": title, "description": title,
                "panelsJSON": json.dumps(panels),
                "optionsJSON": json.dumps({"useMargins": True,
                                           "hidePanelTitles": False}),
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                    "query": {"language": "kuery", "query": ""},
                    "filter": []})}}
        dash["_refs"] = panel_refs(viz_list)
        print(dash_id, put("dashboard", dash_id, dash))

if __name__ == "__main__":
    if "--inspect" in sys.argv:
        import urllib.request as u
        for oid in ["vtc-an-ninh-mang", "gd0-do-log-vtc"]:
            req = u.Request(f"{BASE}/api/saved_objects/dashboard/{oid}",
                headers={"osd-xsrf": "true", "Authorization": "Basic " +
                         base64.b64encode(f"{USER}:{PASS}".encode()).decode()})
            with u.urlopen(req, timeout=30) as r:
                d = json.load(r)
            print(oid, "refs", d.get("references"))
            print("panelsJSON", d["attributes"].get("panelsJSON", "")[:1000])
        sys.exit(0)
    sys.exit(main())
