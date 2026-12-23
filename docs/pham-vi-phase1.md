# Chốt phạm vi hệ thống log (phase 1)
Làm: thu log, lưu bản gốc không sửa được; tìm kiếm alerts/archives; cảnh báo an ninh; chuỗi băm toàn vẹn và sao lưu.
Không làm: giám sát băng thông, hiệu năng, chất lượng tín hiệu (Zabbix + probe TSDuck sau). net-poll giữ nguyên, không phát triển thêm; panel Mbps chuyển trường gốc, xóa scripted field rồi dừng.
Thành phần: syslog-ng TCP/TLS ưu tiên, UDP 514 thiết bị cũ; envelope IP/giờ/mã thiết bị; Wazuh single-node; snmptrapd + MIB HVN/Prostream; agent archives đóng gói /raw/agent/ hằng ngày; alert-relay Telegram nhóm KTCN chỉ api.telegram.org; máy riêng VLAN quản trị, Compose thuần, git.
Lưu: dev 7 ngày; chính thức alerts 90/archives 30/raw 12 tháng chờ pháp chế; tham số hóa.
Toàn vẹn: chattr +i, manifest chuỗi băm hằng ngày gửi email lãnh đạo KTCN + NAS, ký số tuần/tháng khóa offline, restic append-only NAS.
12 luật cảnh báo, ngưỡng im lặng riêng từng nguồn từ GĐ0.
Tiếp theo: đo GĐ0 đủ 7 ngày xuất eps/dung lượng/im lặng/tỷ lệ decoder; nạp MIB thử rút RF; GĐ1 lát cắt dọc 3 nguồn/3 luật/Telegram/chuỗi băm/sao lưu/diễn tập khôi phục, qua Cổng B; verify-gd0.py gộp kiểm tra + mapping index mới.
