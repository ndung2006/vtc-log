# ProView 7100 (độc lập, không qua NMX)

Ba máy 192.168.20.71–.73. Thu SNMP trap qua snmptrapd → syslog-ng
(đã thông GĐ0 21/12/2026, cả ba máy đều có trap về). Nạp MIB
Harmonic để giải mã trap/param (chưa có file MIB từ hãng).

Heartbeat: SNMP poll sysUpTime 5 phút/lần (scripts/proview-poll.py).
Không có NMX ghi đăng nhập/thay đổi cấu hình, bù bằng:
1. FortiGate/switch chỉ cho vùng quản trị vào web/SNMP ProView,
   ghi log và cảnh báo mọi truy cập từ nơi khác.
2. SNMP poll định kỳ tham số quan trọng (tần số, symbol rate,
   dịch vụ đang giải mã, trạng thái đầu ra), cảnh báo khi giá trị
   đổi ngoài lịch vận hành.
3. Sao lưu file cấu hình hằng ngày, so sánh với bản trước.

Community: giữ mặc định theo quyết định phòng KTCN. Bù lại: SNMP
chỉ đọc, chỉ IP máy thu log và vùng quản trị được truy vấn (ACL
thiết bị nếu có + FortiGate), cảnh báo mọi truy vấn SNMP từ nơi
khác. Không ghi giá trị community vào repo; script đọc từ biến
môi trường SNMP_COMMUNITY.
