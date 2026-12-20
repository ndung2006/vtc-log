#!/bin/sh
# Chuan bi /var/ossec/etc cho manager ban thu Coolify.
# Chay trong chinh image wazuh-manager, volume etc gan tai /mnt/etc de
# van nhin thay cay etc mac dinh cua image:
# - Nguon etc mac dinh lay tu cay permanent cua image
#   (/var/ossec/data_tmp/permanent/var/ossec/etc) neu co, fallback
#   /var/ossec/etc. Chep BO SUNG moi file con thieu vao volume, khong
#   ghi de file da co: volume tao tu deploy truoc da co ossec.conf
#   merge nhung thieu internal_options.conf (integratord chet,
#   deploy 20/12/2026) se tu lanh o lan chay nay.
# - Decoders/rules bake trong image init (/opt/vtc-log/decoders,
#   /opt/vtc-log/rules) chep vao $ETC/decoders, $ETC/rules, cap nhat
#   moi lan chay de redeploy nhan ban moi (Coolify khong cap
#   bind-mount thu muc tu repo).
# - Merge cau hinh VTC-LOG vao ossec.conf (idempotent, xem
#   merge-ossec.py): logall_json, nhan syslog 15140 tu syslog-ng,
#   integration custom-telegram.
# - Reset cau hinh Filebeat da sinh trong volume filebeat-etc ve
#   ban goc cua image (/etc/filebeat/filebeat.yml) va xoa keystore
#   cu neu co, truoc khi manager chay cont-init 1-config-filebeat.
#   Redeploy tren volume cu tung treo vo han o buoc do (log dung o
#   "Configuring SSL verification mode."); script goc 4.14.11 chi
#   sed filebeat.yml, khong dung keystore, nen co che treo chua
#   kiem chung duoc -- reset dung cac file cau hinh da sinh la cach
#   an toan de buoc do chay nhu lan dau, khong dung du lieu
#   log/indexer/registry cua Filebeat.
# Bien moi truong ETC_DIR/SRC_ETC_DIR/DECODERS_DIR/RULES_DIR/
# MERGE_SCRIPT/FILEBEAT_ETC_DIR/SRC_FILEBEAT_ETC_DIR/
# FILEBEAT_DATA_DIR chi de test offline tren thu muc tam; deploy
# that khong dat, dung mac dinh duoi day.
set -eu

ETC="${ETC_DIR:-/mnt/etc}"
DECODERS="${DECODERS_DIR:-/opt/vtc-log/decoders}"
RULES="${RULES_DIR:-/opt/vtc-log/rules}"
MERGE="${MERGE_SCRIPT:-/opt/vtc-log/merge-ossec.py}"
FB_ETC="${FILEBEAT_ETC_DIR:-/mnt/filebeat-etc}"
SRC_FB_ETC="${SRC_FILEBEAT_ETC_DIR:-/etc/filebeat}"
FB_DATA="${FILEBEAT_DATA_DIR:-/mnt/filebeat-data}"
mkdir -p "$ETC" "$FB_ETC" "$FB_DATA"

SRC="${SRC_ETC_DIR:-}"
if [ -z "$SRC" ]; then
    if [ -f /var/ossec/data_tmp/permanent/var/ossec/etc/ossec.conf ]; then
        SRC=/var/ossec/data_tmp/permanent/var/ossec/etc
    elif [ -f /var/ossec/etc/ossec.conf ]; then
        SRC=/var/ossec/etc
    fi
fi
if [ -z "$SRC" ] || [ ! -f "$SRC/ossec.conf" ]; then
    echo "[init-manager] khong tim thay etc mac dinh cua image manager" >&2
    echo "[init-manager] kiem tra /var/ossec/data_tmp/permanent/var/ossec/etc" >&2
    exit 1
fi

# Chep bo sung file thieu, giu nguyen file da co trong volume
# (ossec.conf da merge, internal_options.conf da sua tay...).
# cp -n: khong ghi de; -a: giu quyen/symlink cua cay mac dinh.
cp -an "$SRC/." "$ETC/"
echo "[init-manager] da bo sung file etc con thieu tu $SRC"

# Reset dung cac file cau hinh Filebeat da sinh, giu nguyen moi
# file khac trong hai volume (registry/data cua Filebeat, file
# nguoi dung dat them). rm -rf chi tren dung hai duong dan nay de
# ca truong hop chung bi bien thanh thu muc cung tu lanh.
if [ ! -f "$SRC_FB_ETC/filebeat.yml" ]; then
    echo "[init-manager] thieu $SRC_FB_ETC/filebeat.yml trong image" >&2
    exit 1
fi
rm -rf "$FB_ETC/filebeat.yml" "$FB_ETC/filebeat.keystore" \
    "$FB_DATA/filebeat.keystore"
cp -a "$SRC_FB_ETC/filebeat.yml" "$FB_ETC/filebeat.yml"
if [ -f "$SRC_FB_ETC/wazuh-template.json" ]; then
    cp -a "$SRC_FB_ETC/wazuh-template.json" "$FB_ETC/wazuh-template.json"
fi
chmod go-w "$FB_ETC/filebeat.yml" || true
echo "[init-manager] da reset cau hinh Filebeat ve ban goc cua image"

for pair in "$DECODERS:$ETC/decoders" "$RULES:$ETC/rules"; do
    src_dir="${pair%%:*}"
    dst_dir="${pair#*:}"
    if [ -d "$src_dir" ]; then
        mkdir -p "$dst_dir"
        cp -a "$src_dir/." "$dst_dir/"
        echo "[init-manager] da cap nhat $dst_dir tu image"
    else
        echo "[init-manager] thieu thu muc bake $src_dir" >&2
        exit 1
    fi
done

PY="$(command -v python3 || true)"
if [ -z "$PY" ] && [ -x /var/ossec/framework/python/bin/python3 ]; then
    PY=/var/ossec/framework/python/bin/python3
fi
if [ -z "$PY" ]; then
    echo "[init-manager] khong tim thay python3 trong image manager" >&2
    exit 1
fi

"$PY" "$MERGE" "$ETC/ossec.conf"
echo "[init-manager] xong"
