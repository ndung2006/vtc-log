#!/bin/sh
# Chuẩn bị /var/ossec/etc cho manager bản thử Coolify.
# Chạy trong chính image wazuh-manager, volume etc gắn tại /mnt/etc để
# vẫn nhìn thấy cây /var/ossec/etc mặc định của image:
# - Volume trống (lần đầu): chép toàn bộ etc mặc định của image vào
#   volume, tránh việc init gắn volume trước làm mất bước copy-up của
#   Docker và manager thiếu file mặc định.
# - Merge cấu hình VTC-LOG vào ossec.conf (idempotent, xem
#   merge-ossec.py): logall_json, nhận syslog 15140 từ syslog-ng,
#   integration custom-telegram.
set -eu

ETC=/mnt/etc
mkdir -p "$ETC"

if [ ! -f "$ETC/ossec.conf" ]; then
    if [ -f /var/ossec/etc/ossec.conf ]; then
        cp -a /var/ossec/etc/. "$ETC/"
        echo "[init-manager] da chep etc mac dinh cua image vao volume"
    else
        echo "[init-manager] image khong co /var/ossec/etc/ossec.conf" >&2
        echo "[init-manager] kiem tra lai duong dan etc mac dinh cua image manager" >&2
        exit 1
    fi
fi

PY="$(command -v python3 || true)"
if [ -z "$PY" ] && [ -x /var/ossec/framework/python/bin/python3 ]; then
    PY=/var/ossec/framework/python/bin/python3
fi
if [ -z "$PY" ]; then
    echo "[init-manager] khong tim thay python3 trong image manager" >&2
    exit 1
fi

"$PY" /opt/vtc-log/merge-ossec.py "$ETC/ossec.conf"
echo "[init-manager] xong"
