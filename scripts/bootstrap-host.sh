#!/usr/bin/env bash
# Chuẩn bị máy mới log-hn-01 (Ubuntu Server LTS) cho hệ thống log tập trung.
#
# Mặc định --dry-run: chỉ in kế hoạch lệnh, không cần root, không đổi hệ
# thống. Chạy thật: sudo scripts/bootstrap-host.sh --apply [tham số].
# Script idempotent (chạy lại không hỏng), không tự reboot, không xóa dữ
# liệu. Ổ dữ liệu phải mount sẵn /data/raw (HDD) + /data/index (SSD) qua
# /etc/fstab theo UUID trước khi chạy --apply; script chỉ kiểm tra và tạo
# thư mục con, không tự phân vùng/format.
#
# Tham số:
#   --apply              thực thi thật (mặc định dry-run)
#   --hostname NAME      mặc định log-hn-01
#   --admin-user NAME    user quản trị SSH, mặc định vtcadmin
#   --admin-cidr CIDR    dải quản trị mở 443/22, mặc định 10.0.9.0/24
#   --vpn-cidr CIDR      dải VPN quản trị (tùy chọn, mở thêm 443/22)
#   --source-cidr CIDR   dải nguồn log mở 514/6514/162/1514/1515
#                        (lặp lại được; mặc định 10.0.0.0/8, thu hẹp theo
#                        inventory thật trước nghiệm thu)
#   --ntp-server HOST    máy chủ NTP Headend (bắt buộc khi --apply)
#   --data-root DIR      mặc định /data
set -euo pipefail

APPLY=0
HOSTNAME_WANT="log-hn-01"
ADMIN_USER="vtcadmin"
ADMIN_CIDR="10.0.9.0/24"
VPN_CIDR=""
SOURCE_CIDRS=()
NTP_SERVER=""
DATA_ROOT="/data"

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --hostname) HOSTNAME_WANT="$2"; shift 2 ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --admin-cidr) ADMIN_CIDR="$2"; shift 2 ;;
    --vpn-cidr) VPN_CIDR="$2"; shift 2 ;;
    --source-cidr) SOURCE_CIDRS+=("$2"); shift 2 ;;
    --ntp-server) NTP_SERVER="$2"; shift 2 ;;
    --data-root) DATA_ROOT="$2"; shift 2 ;;
    *) echo "tham so khong ro: $1" >&2; exit 2 ;;
  esac
done
[ "${#SOURCE_CIDRS[@]}" -eq 0 ] && SOURCE_CIDRS=("10.0.0.0/8")

log() { printf '\n== %s\n' "$*"; }
# run: dry-run chỉ in lệnh; --apply chạy thật.
run() {
  if [ "$APPLY" -eq 1 ]; then
    printf '+ %s\n' "$*"
    "$@"
  else
    printf '[dry-run] %s\n' "$*"
  fi
}
# write_file <path> <mode>: nội dung từ stdin; dry-run in nội dung sẽ ghi.
write_file() {
  local path="$1" mode="$2"
  if [ "$APPLY" -eq 1 ]; then
    printf '+ ghi %s (mode %s)\n' "$path" "$mode"
    install -m "$mode" /dev/stdin "$path"
  else
    printf '[dry-run] ghi %s (mode %s):\n' "$path" "$mode"
    sed 's/^/    /'
  fi
}

log "Kiem tra dieu kien"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "OS: ${PRETTY_NAME:-khong ro} (ID=${ID:-?}, VERSION_CODENAME=${VERSION_CODENAME:-?})"
  if [ "${ID:-}" != "ubuntu" ] && [ "$APPLY" -eq 1 ]; then
    echo "LOI: chi ho tro Ubuntu Server LTS" >&2; exit 1
  fi
else
  echo "CANH BAO: khong doc duoc /etc/os-release"
fi
if [ "$APPLY" -eq 1 ]; then
  [ "$(id -u)" -eq 0 ] || { echo "LOI: --apply can chay root (sudo)" >&2; exit 1; }
  [ -n "$NTP_SERVER" ] || { echo "LOI: --apply can --ntp-server (NTP Headend)" >&2; exit 1; }
  for d in "$DATA_ROOT/raw" "$DATA_ROOT/index"; do
    mountpoint -q "$d" || echo "CANH BAO: $d chua phai diem mount rieng (kiem tra fstab/UUID)"
  done
  df -h "$DATA_ROOT" || true
else
  echo "[dry-run] kiem tra root/NTP/mount se chay khi --apply"
  [ -n "$NTP_SERVER" ] || NTP_SERVER="ntp-headend-noi-bo"
fi

log "Hostname + cap nhat goi co ban"
run hostnamectl set-hostname "$HOSTNAME_WANT"
run apt-get update
run apt-get install -y ca-certificates curl gnupg chrony ufw

log "Docker Engine + Compose v2 (kho chinh thuc Docker)"
run install -m 0755 -d /etc/apt/keyrings
if [ "$APPLY" -eq 1 ]; then
  if [ ! -f /etc/apt/keyrings/docker.gpg ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
      | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
else
  echo "[dry-run] tai khoa Docker ve /etc/apt/keyrings/docker.gpg (neu chua co)"
  echo "[dry-run] ghi /etc/apt/sources.list.d/docker.list theo VERSION_CODENAME"
fi
run apt-get update
run apt-get install -y docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin
run systemctl enable --now docker

log "User quan tri + SSH hardening"
if [ "$APPLY" -eq 1 ] && ! id "$ADMIN_USER" >/dev/null 2>&1; then
  run useradd -m -s /bin/bash "$ADMIN_USER"
else
  echo "[dry-run/da co] useradd -m -s /bin/bash $ADMIN_USER (neu chua ton tai)"
fi
run usermod -aG docker "$ADMIN_USER"
echo "LUU Y: cai khoa SSH cong khai cua nguoi phu trach vao ~$ADMIN_USER/.ssh/authorized_keys truoc khi tat dang nhap mat khau."
write_file /etc/ssh/sshd_config.d/99-vtc-log.conf 0644 <<EOF
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers $ADMIN_USER
EOF
run sshd -t
run systemctl reload ssh

log "Tham so kernel cho Wazuh indexer"
write_file /etc/sysctl.d/99-wazuh.conf 0644 <<'EOF'
vm.max_map_count=262144
EOF
run sysctl --system

log "NTP chrony -> Headend ($NTP_SERVER)"
write_file /etc/chrony/conf.d/vtc-ntp.conf 0644 <<EOF
server $NTP_SERVER iburst
EOF
run systemctl enable --now chrony
run chronyc tracking

log "Thu muc du lieu $DATA_ROOT (quyen 0750)"
for d in raw index manifest certs wazuh/etc wazuh/logs; do
  run install -d -m 0750 "$DATA_ROOT/$d"
done

log "Tuong lua ufw: mac dinh chan, chi mo theo dai da khai"
run ufw default deny incoming
run ufw default allow outgoing
for cidr in "${SOURCE_CIDRS[@]}"; do
  run ufw allow from "$cidr" to any port 514 proto udp
  run ufw allow from "$cidr" to any port 514 proto tcp
  run ufw allow from "$cidr" to any port 6514 proto tcp
  run ufw allow from "$cidr" to any port 162 proto udp
  run ufw allow from "$cidr" to any port 1514 proto tcp
  run ufw allow from "$cidr" to any port 1514 proto udp
  run ufw allow from "$cidr" to any port 1515 proto tcp
done
for cidr in "$ADMIN_CIDR" "$VPN_CIDR"; do
  [ -n "$cidr" ] || continue
  run ufw allow from "$cidr" to any port 443 proto tcp
  run ufw allow from "$cidr" to any port 22 proto tcp
done
if [ "$APPLY" -eq 1 ]; then
  run ufw --force enable
  run ufw status verbose
else
  echo "[dry-run] ufw --force enable (sau khi da mo 22 tu dai quan tri)"
fi

log "Xong"
if [ "$APPLY" -eq 1 ]; then
  echo "Buoc tiep: clone repo vtc-log, cp .env.example .env, kiem chung tag/digest"
  echo "image, sinh chung chi, docker compose up -d. Khong tu reboot."
else
  echo "Day la ke hoach dry-run. Chay lai voi --apply --ntp-server <NTP Headend>"
  echo "tren may moi sau khi da mount $DATA_ROOT/raw (HDD) + $DATA_ROOT/index (SSD)."
fi
