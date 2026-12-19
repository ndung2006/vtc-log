#!/usr/bin/env python3
"""Tạo 3 vai nội bộ GĐ1 + tài khoản dashboard qua API bảo mật của indexer.

Khớp ma trận docs/phan-quyen-dang-nhap.md (GĐ1 tài khoản nội bộ, không
AD/LDAP):
  nguoi-xem     chỉ đọc wazuh-alerts-*
  dieu-tra      đọc thêm wazuh-archives-*
  quan-tri-log  như dieu-tra + ghi đối tượng dashboard (tenant) và quyền
                cluster mức vận hành; sửa luật/decoder vẫn qua git,
                không qua dashboard. Không vai nào ghi/xóa được index,
                không vai nào xóa được log gốc /raw (nằm ngoài indexer).

API OpenSearch Security (Wazuh indexer):
  PUT /_plugins/_security/api/roles/<vai>
  PUT /_plugins/_security/api/internalusers/<user>
  PUT /_plugins/_security/api/rolesmapping/<vai>

Mặc định --dry-run in kế hoạch (mật khẩu che). --apply gọi API thật với
INDEXER_URL / INDEXER_USERNAME / INDEXER_PASSWORD từ môi trường; chạy
trong mạng core (indexer 9200 không publish ra host), ví dụ:
  docker compose exec integrity python3 /opt/vtc-log/scripts/provision-roles.py \
      --users /opt/vtc-log/inventory/users.csv --apply

File user CSV: username,role (không chứa mật khẩu). Mật khẩu từng user:
đọc từ biến VTCLOG_USER_PASSWORD nếu đặt (dùng chung, chỉ để khởi tạo rồi
bắt đổi), ngược lại sinh ngẫu nhiên và in ra MỘT LẦN khi --apply để bàn
giao trực tiếp; không ghi mật khẩu vào repo hay log file.
"""
import argparse
import base64
import csv
import json
import os
import secrets
import ssl
import sys
import urllib.request

ROLES = {
    "nguoi-xem": {
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{
            "index_patterns": ["wazuh-alerts-*"],
            "allowed_actions": ["read", "search"],
        }],
        "tenant_permissions": [{
            "tenant_patterns": ["global_tenant"],
            "allowed_actions": ["kibana_all_read"],
        }],
    },
    "dieu-tra": {
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{
            "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
            "allowed_actions": ["read", "search"],
        }],
        "tenant_permissions": [{
            "tenant_patterns": ["global_tenant"],
            "allowed_actions": ["kibana_all_read"],
        }],
    },
    "quan-tri-log": {
        "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor"],
        "index_permissions": [{
            "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
            "allowed_actions": ["read", "search"],
        }],
        "tenant_permissions": [{
            "tenant_patterns": ["global_tenant"],
            "allowed_actions": ["kibana_all_write"],
        }],
    },
}


def load_users(path):
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    users = []
    for row in rows:
        username = (row.get("username") or "").strip()
        role = (row.get("role") or "").strip()
        if not username or username.startswith("#"):
            continue
        if role not in ROLES:
            raise ValueError(
                f"vai khong hop le cho {username}: {role!r} "
                f"(chi {sorted(ROLES)})")
        users.append({"username": username, "role": role})
    return users


def build_plan(users, password_fn=None):
    """Kế hoạch gọi API: list (method, path, payload). Mật khẩu qua password_fn."""
    password_fn = password_fn or (lambda _u: "***")
    plan = []
    for role in sorted({u["role"] for u in users} | set(ROLES)):
        plan.append(("PUT", f"/_plugins/_security/api/roles/{role}",
                     ROLES[role]))
    for user in users:
        plan.append((
            "PUT",
            f"/_plugins/_security/api/internalusers/{user['username']}",
            {"password": password_fn(user["username"]),
             "backend_roles": [user["role"]]}))
    for role in sorted({u["role"] for u in users}):
        members = [u["username"] for u in users if u["role"] == role]
        plan.append(("PUT", f"/_plugins/_security/api/rolesmapping/{role}",
                     {"users": members}))
    return plan


def _request(method, url, username, password, payload, insecure=False):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Basic {token}"},
        method=method)
    context = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(request, timeout=30, context=context) as resp:
        return resp.status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", default="",
                        help="CSV username,role (khong chua mat khau)")
    parser.add_argument("--apply", action="store_true",
                        help="goi API that (mac dinh dry-run)")
    parser.add_argument("--insecure", action="store_true",
                        help="bo qua kiem tra TLS (chi may thu)")
    args = parser.parse_args(argv)

    users = load_users(args.users) if args.users else []
    generated = {}

    def password_for(username):
        shared = os.environ.get("VTCLOG_USER_PASSWORD", "")
        if shared:
            return shared
        if username not in generated:
            generated[username] = secrets.token_urlsafe(18)
        return generated[username]

    if not args.apply:
        for method, path, payload in build_plan(users):
            print(f"{method} {path}")
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        print("DRY-RUN: chua goi API, mat khau da che. Them --apply de tao that.")
        return 0

    base_url = os.environ.get("INDEXER_URL", "").rstrip("/")
    username = os.environ.get("INDEXER_USERNAME", "admin")
    password = os.environ.get("INDEXER_PASSWORD", "")
    if not base_url or not password:
        print("thieu INDEXER_URL / INDEXER_PASSWORD trong moi truong",
              file=sys.stderr)
        return 2
    for method, path, payload in build_plan(users, password_for):
        status = _request(method, base_url + path, username, password,
                          payload, args.insecure)
        print(f"{method} {path}: HTTP {status}")
    if generated:
        print("\nMAT KHAU KHOI TAO (in mot lan, ban giao truc tiep, "
              "bat doi khi dang nhap lan dau):")
        for name, secret in generated.items():
            print(f"  {name}: {secret}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
