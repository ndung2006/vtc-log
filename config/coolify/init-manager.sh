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
# Bien moi truong ETC_DIR/SRC_ETC_DIR/DECODERS_DIR/RULES_DIR/
# MERGE_SCRIPT chi de test offline tren thu muc tam; deploy that
# khong dat, dung mac dinh duoi day.
set -eu

ETC="${ETC_DIR:-/mnt/etc}"
DECODERS="${DECODERS_DIR:-/opt/vtc-log/decoders}"
RULES="${RULES_DIR:-/opt/vtc-log/rules}"
MERGE="${MERGE_SCRIPT:-/opt/vtc-log/merge-ossec.py}"
mkdir -p "$ETC"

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
