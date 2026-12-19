#!/usr/bin/env python3
"""Script integratord phía Wazuh manager: chuyển cảnh báo sang alert-relay.

Wazuh integratord gọi script trong /var/ossec/integrations/ với tham số:
  custom-telegram.py <file-canh-bao.json> <api-key> <hook-url>
(đối chiếu lại quy ước tham số với phiên bản Wazuh 4.x đã ghim ở GĐ1 bằng
wazuh-logtest/manager thật). Tên file phải khớp <name> trong khối
<integration> của ossec.conf: custom-telegram.

Script CHỈ trích tên luật, mức, tên thiết bị, thời gian rồi POST sang
alert-relay (http://alert-relay:8080/alert, mạng core). Không chuyển
full_log, IP nguồn, tên tài khoản — relay còn lọc thêm một lớp nữa.
Relay không tới được: ghi cảnh báo đã trích vào hàng đợi file cục bộ
(RELAY_FALLBACK_DIR) để không mất cảnh báo, watchdog/vận hành xử lý sau.
Bí mật dùng chung đọc từ biến môi trường RELAY_SHARED_SECRET nếu có.
"""
import json
import os
import sys
import time
import urllib.request
import uuid

RELAY_URL = os.environ.get("RELAY_URL", "http://alert-relay:8080/alert")
FALLBACK_DIR = os.environ.get("RELAY_FALLBACK_DIR",
                              "/var/ossec/logs/relay-queue")


def extract_alert(wazuh_alert):
    """Trích đúng trường được phép gửi; bỏ full_log/srcip/user/..."""
    rule = wazuh_alert.get("rule") or {}
    agent = wazuh_alert.get("agent") or {}
    data = wazuh_alert.get("data") or {}
    device = (data.get("device_id") or agent.get("name")
              or wazuh_alert.get("location") or "khong ro")
    return {
        "rule_id": rule.get("id"),
        "rule_name": rule.get("description") or "Canh bao Wazuh",
        "level": rule.get("level"),
        "device": device,
        "time": wazuh_alert.get("timestamp") or "",
        "status": "firing",
    }


def post_to_relay(payload, relay_url=None, secret=None, opener=None):
    relay_url = relay_url or RELAY_URL
    secret = os.environ.get("RELAY_SHARED_SECRET", "") if secret is None else secret
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["X-Relay-Token"] = secret
    request = urllib.request.Request(
        relay_url, data=json.dumps(payload).encode(),
        headers=headers, method="POST")
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=10) as response:
        return response.status in (200, 202)


def queue_fallback(payload, fallback_dir=None):
    fallback_dir = fallback_dir or FALLBACK_DIR
    os.makedirs(fallback_dir, exist_ok=True)
    name = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}.json"
    tmp = os.path.join(fallback_dir, name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)
    os.replace(tmp, os.path.join(fallback_dir, name))
    return name


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("thieu tham so file canh bao", file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8") as fh:
        wazuh_alert = json.load(fh)
    payload = extract_alert(wazuh_alert)
    try:
        if post_to_relay(payload):
            return 0
        raise RuntimeError("relay tra ma loi")
    except Exception as exc:
        print(f"khong gui duoc sang relay ({exc}), ghi hang doi cuc bo",
              file=sys.stderr)
        queue_fallback(payload)
        return 0


if __name__ == "__main__":
    sys.exit(main())
