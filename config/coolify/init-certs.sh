#!/bin/sh
# Init một lần cho bản thử Coolify (chạy lại vẫn an toàn/idempotent):
# 1) Sao chép cert Wazuh của manager sang volume riêng với đúng tên
#    filebeat mà manager/filebeat chờ: /etc/ssl/root-ca.pem,
#    /etc/ssl/filebeat.pem, /etc/ssl/filebeat.key.
# 2) Sinh CA + cert máy chủ tự ký cho syslog-ng TLS 6514 vào volume
#    syslogng-certs nếu chưa có (server.key/server.crt/ca.crt).
#    peer-verify(yes) trong syslog-ng.conf nghĩa là phía gửi TLS phải
#    trình cert do CA này ký; collector Khánh Hòa thật sẽ được cấp
#    cert client riêng ở GĐ1, bản thử chỉ cần stack khởi động được.
set -eu

WAZUH_CERTS=/wazuh-certs
MANAGER_CERTS=/manager-certs
INDEXER_CERTS=/indexer-certs
DASHBOARD_CERTS=/dashboard-certs
SYSLOGNG_CERTS=/syslogng-certs

mkdir -p "$MANAGER_CERTS" "$INDEXER_CERTS" "$DASHBOARD_CERTS" "$SYSLOGNG_CERTS"

for f in root-ca-manager.pem wazuh.manager.pem wazuh.manager-key.pem; do
    if [ ! -f "$WAZUH_CERTS/$f" ]; then
        echo "[init-certs] THIEU $WAZUH_CERTS/$f - generator chua chay xong?" >&2
        ls -la "$WAZUH_CERTS" >&2 || true
        exit 1
    fi
done

cp "$WAZUH_CERTS/root-ca-manager.pem" "$MANAGER_CERTS/root-ca.pem"
cp "$WAZUH_CERTS/wazuh.manager.pem" "$MANAGER_CERTS/filebeat.pem"
cp "$WAZUH_CERTS/wazuh.manager-key.pem" "$MANAGER_CERTS/filebeat.key"
chmod 644 "$MANAGER_CERTS/root-ca.pem" "$MANAGER_CERTS/filebeat.pem"
chmod 640 "$MANAGER_CERTS/filebeat.key"
# UID 999 là user wazuh trong image manager (generator cũng gán chủ
# sở hữu này cho cert manager); filebeat đọc key bằng user đó.
chown 999:999 "$MANAGER_CERTS/root-ca.pem" "$MANAGER_CERTS/filebeat.pem" \
    "$MANAGER_CERTS/filebeat.key" || true
echo "[init-certs] da chuan bi cert manager tai $MANAGER_CERTS"

# Indexer/dashboard chi nhan dung cert cua minh, khong nhan root-ca.key.
for f in root-ca.pem wazuh.indexer.pem wazuh.indexer-key.pem admin.pem admin-key.pem; do
    if [ ! -f "$WAZUH_CERTS/$f" ]; then
        echo "[init-certs] THIEU $WAZUH_CERTS/$f" >&2
        exit 1
    fi
    cp "$WAZUH_CERTS/$f" "$INDEXER_CERTS/$f"
done
chmod 644 "$INDEXER_CERTS"/*.pem
chmod 640 "$INDEXER_CERTS/wazuh.indexer-key.pem" "$INDEXER_CERTS/admin-key.pem"
chown -R 1000:1000 "$INDEXER_CERTS" || true
cp "$WAZUH_CERTS/root-ca.pem" "$DASHBOARD_CERTS/root-ca.pem"
chmod 644 "$DASHBOARD_CERTS/root-ca.pem"
chown -R 1000:1000 "$DASHBOARD_CERTS" || true
echo "[init-certs] da chuan bi cert indexer/dashboard (khong gom khoa CA)"

if [ -f "$SYSLOGNG_CERTS/server.crt" ] && [ -f "$SYSLOGNG_CERTS/server.key" ] \
    && [ -f "$SYSLOGNG_CERTS/ca.crt" ]; then
    echo "[init-certs] cert syslog-ng da co, giu nguyen"
    exit 0
fi

# CA nội bộ riêng cho kênh TLS thu log (không dùng CA của Wazuh).
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$SYSLOGNG_CERTS/ca.key" -out "$SYSLOGNG_CERTS/ca.crt" \
    -subj "/CN=VTC-LOG syslog-ng CA/O=VTC Digital/C=VN" 2>/dev/null
openssl req -newkey rsa:2048 -nodes \
    -keyout "$SYSLOGNG_CERTS/server.key" -out /tmp/server.csr \
    -subj "/CN=syslog-ng/O=VTC Digital/C=VN" 2>/dev/null
printf 'subjectAltName=DNS:syslog-ng,DNS:localhost,IP:127.0.0.1\n' > /tmp/server.ext
openssl x509 -req -in /tmp/server.csr -days 825 \
    -CA "$SYSLOGNG_CERTS/ca.crt" -CAkey "$SYSLOGNG_CERTS/ca.key" \
    -CAcreateserial -extfile /tmp/server.ext \
    -out "$SYSLOGNG_CERTS/server.crt" 2>/dev/null
chmod 644 "$SYSLOGNG_CERTS/ca.crt" "$SYSLOGNG_CERTS/server.crt"
chmod 640 "$SYSLOGNG_CERTS/ca.key" "$SYSLOGNG_CERTS/server.key"
echo "[init-certs] da sinh cert syslog-ng tu ky (CA rieng, 825 ngay)"
