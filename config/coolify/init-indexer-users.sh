#!/bin/sh
# Sinh internal_users.yml cho Wazuh indexer từ biến môi trường, chạy
# trong chính image wazuh/wazuh-indexer để dùng hash.sh đi kèm
# (plugins/opensearch-security/tools/hash.sh, đọc mật khẩu từ biến
# môi trường qua cờ -env). Không hash nào được commit vào repo.
#
# LUÔN sinh lại internal_users.yml từ biến môi trường: named volume
# indexer-security được Docker chép sẵn file mặc định của image khi
# container indexer được tạo, nên kiểm tra "file đã có thì giữ" sẽ
# giữ luôn mật khẩu mặc định của Wazuh (vấp thật 20/12/2026: file
# trong volume mang ngày của image, admin 401 với mật khẩu env).
# Indexer chỉ nạp file vào chỉ mục bảo mật ở lần khởi động đầu;
# đổi mật khẩu sau đó phải nạp lại bằng securityadmin.sh (xem
# docs/coolify-dev.md) hoặc xóa volume indexer-data + indexer-security.
set -eu

OUT=/mnt/security/internal_users.yml
TMPL=/tmpl/internal_users.yml.tmpl

# Mật khẩu admin và kibanaserver: bản thử dùng chung
# WAZUH_INDEXER_PASSWORD nếu không đặt riêng WAZUH_DASHBOARD_PASSWORD.
# Dashboard vốn đã nhận mật khẩu admin qua INDEXER_PASSWORD trong mẫu
# chính thức nên dùng chung không mở thêm bề mặt ở bản thử; hệ chính
# thức tách riêng hai mật khẩu.
ADMIN_PW="${WAZUH_INDEXER_PASSWORD:-}"
KIBANA_PW="${WAZUH_DASHBOARD_PASSWORD:-$ADMIN_PW}"
if [ -z "$ADMIN_PW" ] || [ "$ADMIN_PW" = "REPLACE" ]; then
    echo "[init-indexer-users] THIEU WAZUH_INDEXER_PASSWORD trong bien moi truong Coolify" >&2
    exit 1
fi

cd /usr/share/wazuh-indexer
export JAVA_HOME="${JAVA_HOME:-/usr/share/wazuh-indexer/jdk}"

hash_pw() {
    # hash.sh in vài dòng log rồi dòng hash bcrypt cuối cùng.
    PW="$1" bash plugins/opensearch-security/tools/hash.sh -env PW | tail -n 1
}

ADMIN_HASH="$(hash_pw "$ADMIN_PW")"
KIBANA_HASH="$(hash_pw "$KIBANA_PW")"

case "$ADMIN_HASH" in
    '$2a$'*|'$2y$'*|'$2b$'*) ;;
    *) echo "[init-indexer-users] hash.sh khong tra hash bcrypt hop le" >&2; exit 1 ;;
esac
case "$KIBANA_HASH" in
    '$2a$'*|'$2y$'*|'$2b$'*) ;;
    *) echo "[init-indexer-users] hash.sh khong tra hash bcrypt hop le (kibanaserver)" >&2; exit 1 ;;
esac

mkdir -p /mnt/security
# Giu cac file security mac dinh cua image (roles.yml...) truoc khi ghi
# de internal_users.yml: volume gan de len thu muc config/opensearch-
# security cua indexer nen khong duoc lam mat file mac dinh.
for src in /usr/share/wazuh-indexer/config/opensearch-security \
           /usr/share/wazuh-indexer/opensearch-security; do
    if [ -d "$src" ]; then
        cp -an "$src/." /mnt/security/ 2>/dev/null || true
        echo "[init-indexer-users] da chep file security mac dinh tu $src"
        break
    fi
done
# Dùng | làm dấu phân cách sed vì hash bcrypt chứa / và $.
sed -e "s|__ADMIN_HASH__|$ADMIN_HASH|" \
    -e "s|__KIBANASERVER_HASH__|$KIBANA_HASH|" \
    "$TMPL" > "$OUT.tmp"
if grep -q '__.*_HASH__' "$OUT.tmp"; then
    echo "[init-indexer-users] con placeholder chua thay trong internal_users.yml" >&2
    rm -f "$OUT.tmp"
    exit 1
fi
chmod 640 "$OUT.tmp"
# UID 1000 là user wazuh-indexer trong image.
chown 1000:1000 "$OUT.tmp" || true
mv "$OUT.tmp" "$OUT"
echo "[init-indexer-users] da sinh internal_users.yml (admin + kibanaserver)"
