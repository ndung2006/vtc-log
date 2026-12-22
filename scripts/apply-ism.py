#!/usr/bin/env python3
"""Áp chính sách ISM xóa chỉ mục theo thời hạn lên Wazuh indexer.

  wazuh-alerts-*    xóa sau RETENTION_ALERTS_DAYS ngày   (mặc định 90)
  wazuh-archives-*  xóa sau RETENTION_ARCHIVES_DAYS ngày (mặc định 30)

Policy gốc ở config/wazuh/ism/*.json; script thay min_index_age theo biến
môi trường rồi PUT /_plugins/_ism/policies/<tên> (idempotent: chạy lại
không đổi kết quả; nếu policy đã tồn tại, lấy seq_no/primary_term hiện tại
gắn vào query theo yêu cầu API OpenSearch ISM khi cập nhật).

Mặc định --dry-run in payload, không gọi mạng. Chạy thật cần --apply và
INDEXER_URL / INDEXER_USERNAME / INDEXER_PASSWORD trong môi trường.
Indexer 9200 không publish ra host: chạy trong mạng core, ví dụ
  docker compose exec integrity python3 /opt/vtc-log/scripts/apply-ism.py --apply
Chứng chỉ nội bộ: mặc định kiểm tra TLS; chỉ dùng --insecure trên máy thử
khi chưa gắn CA, không dùng vận hành thật.
"""
import argparse
import base64
import copy
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICIES = [
    ("vtc-alerts-retention", "config/wazuh/ism/alerts-policy.json",
     "RETENTION_ALERTS_DAYS", 90),
    ("vtc-archives-retention", "config/wazuh/ism/archives-policy.json",
     "RETENTION_ARCHIVES_DAYS", 30),
]


def load_policy(rel_path, days):
    with open(os.path.join(REPO, rel_path), encoding="utf-8") as fh:
        payload = json.load(fh)
    payload = copy.deepcopy(payload)
    for state in payload["policy"]["states"]:
        for transition in state.get("transitions", []):
            conditions = transition.get("conditions", {})
            if "min_index_age" in conditions:
                conditions["min_index_age"] = f"{days}d"
    return payload


def build_payloads(env=None):
    """Trả list (tên policy, payload) với số ngày lấy từ môi trường."""
    env = os.environ if env is None else env
    result = []
    for name, rel_path, var, default in POLICIES:
        days = int(env.get(var, default))
        if days <= 0:
            raise ValueError(f"{var} phai > 0, nhan {days}")
        result.append((name, load_policy(rel_path, days)))
    return result


def _request(method, url, username, password, payload=None, insecure=False):
    headers = {"Content-Type": "application/json"}
    if username:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers=headers, method=method)
    context = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(request, timeout=30, context=context) as resp:
        return resp.status, json.loads(resp.read() or b"{}")


def apply_policies(base_url, username, password, payloads, insecure=False):
    base = base_url.rstrip("/")
    applied = []
    for name, payload in payloads:
        url = f"{base}/_plugins/_ism/policies/{name}"
        try:
            _status, current = _request("GET", url, username, password,
                                        insecure=insecure)
            seq = current.get("_seq_no")
            term = current.get("_primary_term")
            if seq is not None and term is not None:
                url = f"{url}?if_seq_no={seq}&if_primary_term={term}"
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
        status, _body = _request("PUT", url, username, password, payload,
                                 insecure=insecure)
        applied.append((name, status))
        # Gan policy vao ca index da ton tai (ism_template chi gan index moi)
        pat = "wazuh-alerts-4.x-*" if "alerts" in name else "wazuh-archives-4.x-*"
        try:
            st, _b = _request("POST", f"{base}/_plugins/_ism/add/{pat}",
                              username, password, {"policy_id": name},
                              insecure=insecure)
            applied.append((f"add {pat}", st))
        except Exception as exc:
            applied.append((f"add {pat} loi {exc}", 0))
    return applied


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true",
                        help="goi API that (mac dinh dry-run in payload)")
    parser.add_argument("--insecure", action="store_true",
                        help="bo qua kiem tra TLS (chi may thu)")
    args = parser.parse_args(argv)

    payloads = build_payloads()
    if not args.apply:
        for name, payload in payloads:
            print(f"PUT /_plugins/_ism/policies/{name}")
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        print("DRY-RUN: chua goi API. Them --apply de ap dung.")
        return 0

    base_url = os.environ.get("INDEXER_URL", "")
    username = os.environ.get("INDEXER_USERNAME", "admin")
    password = os.environ.get("INDEXER_PASSWORD", "")
    if not base_url or not password:
        print("thieu INDEXER_URL / INDEXER_PASSWORD trong moi truong",
              file=sys.stderr)
        return 2
    for name, status in apply_policies(base_url, username, password,
                                       payloads, args.insecure):
        print(f"APPLIED {name}: HTTP {status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
