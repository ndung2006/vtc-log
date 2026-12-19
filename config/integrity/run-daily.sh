#!/bin/sh
# Job hằng ngày của khối toàn vẹn (K7) cho ngày hôm trước:
# 1) đóng gói archives.json của agent vào /raw/agent/
# 2) tạo manifest SHA-256 nối chuỗi băm, in anchor để gửi ra ngoài
# SKELETON: đường dẫn archives.json và cách gửi anchor (email nội bộ) xác nhận
# ở GĐ1. Việc nén raw .gz, chattr +i từng file và xóa hết hạn chạy trên HOST
# (container không có quyền chattr), xem docs/quy-trinh.md.
set -eu
YESTERDAY="$(date -d 'yesterday' +%F 2>/dev/null || date -v-1d +%F)"
python3 /opt/vtc-log/scripts/pack_agent_archives.py \
    --archives /wazuh-logs/archives/archives.json \
    --raw /raw --date "$YESTERDAY"
python3 /opt/vtc-log/scripts/manifest.py create \
    --raw /raw --manifest-dir /manifest --date "$YESTERDAY"
# TODO GĐ1: gửi anchor ra ngoài (email lãnh đạo phòng KTCN + NAS) ngay sau bước trên.
