# Checklist lấy mẫu log thiết bị — GĐ0

Mẫu log thật là đầu vào để viết decoder Wazuh cho thiết bị broadcast/CA/
uplink (mẫu trong repo hiện là giả lập). Dùng checklist này khi đi lấy mẫu
theo đợt trong `docs/gd0-do-log.md`. Mỗi nhóm thiết bị lấy đủ các sự kiện
liệt kê; sự kiện nào không kích hoạt an toàn được thì ghi "chưa có mẫu —
lý do" thay vì ép thiết bị.

## Quy tắc chung

- Chỉ bật **gửi** log và tạo sự kiện thử vô hại (đăng nhập bằng tài khoản
  thử, xem cấu hình). Không đổi tham số phát sóng/CA/uplink để lấy mẫu,
  không thao tác giờ cao điểm, người phụ trách thiết bị đi cùng với
  Headend/CA/uplink. Đường lùi ghi sẵn trước khi thao tác.
- Mỗi loại sự kiện lấy **tối thiểu 3–5 dòng mẫu** (đủ thấy trường nào cố
  định, trường nào thay đổi), riêng sự kiện hiếm (khởi động lại, cảnh báo
  phần cứng) 1 dòng thật cũng quý — không tự gây sự cố để lấy.
- Ghi kèm mỗi mẫu: thiết bị, firmware/phiên bản nếu xem được, cách thu
  (syslog TCP/TLS/UDP, SNMP trap, xuất file), giờ kích hoạt sự kiện và giờ
  log về máy thu (để đo độ lệch giờ + độ trễ), người lấy mẫu.
- Trường decoder cần thấy trong mẫu: **thời gian sự kiện, thiết bị/nguồn,
  người dùng (nếu có), IP nguồn (nếu có), hành động, đối tượng bị tác
  động, kết quả thành công/thất bại, mức độ**. Mẫu thiếu trường nào thì ghi
  rõ thiếu — đó là thông tin để quyết định luật cảnh báo có làm được không.
- Lưu mẫu thô trong thư mục hồ sơ GĐ0 ngoài repo; chỉ bản đã làm sạch
  (mục cuối) mới đưa vào repo làm dữ liệu thử decoder.

## Checklist theo nhóm thiết bị

### Biên và truy cập từ xa

- [ ] **FortiGate 100D** — đăng nhập quản trị đúng/sai, đăng xuất, đổi cấu
  hình (tạo/sửa một đối tượng thử rồi xóa), đổi luật tường lửa trên chính
  sách thử, VPN đăng nhập đúng/sai, kết nối bị chặn, traffic được phép
  (vùng quản trị/CSDL), cảnh báo hệ thống. Kích hoạt: tài khoản thử, cửa sổ
  thấp điểm, không sửa chính sách đang chạy. Tối thiểu 5 dòng/loại.
- [ ] **OpenVPN** — đăng nhập đúng, sai mật khẩu, sai chứng chỉ/OTP nếu có,
  ngắt kết nối, IP nguồn lạ (từ mạng thử được phép). Kích hoạt: tài khoản
  VPN thử. Tối thiểu 5 dòng/loại, ghi rõ có trường IP nguồn + tên tài khoản.
- [ ] **F-DDH BOX (FSI)** — kết nối ra bị chặn tới đích thử, cảnh báo máy
  chủ độc hại (mẫu thật nếu có sẵn trong lịch sử, không tự tạo lưu lượng
  độc), thay đổi cấu hình giám sát. Phối hợp đầu mối FSI. Tối thiểu 3 dòng/loại.

### Thiết bị ATTT hiện có

- [ ] **V2Secure WAF** — yêu cầu bị chặn, đăng nhập quản trị, đổi chính
  sách thử. Qua đầu mối V2Secure nếu cần bật chuyển tiếp. Tối thiểu 3 dòng/loại.
- [ ] **V2Secure NIPS** — cảnh báo xâm nhập (mẫu lịch sử hoặc lưu lượng thử
  được hãng hướng dẫn), đổi chính sách. Tối thiểu 3 dòng/loại.
- [ ] **V2Secure NAC** — thiết bị lạ bị chặn/cách ly, đăng nhập quản trị,
  đổi chính sách truy cập thử. Tối thiểu 3 dòng/loại.
- [ ] **Symantec SEPM** — phát hiện mã độc (file EICAR thử nếu chính sách
  cho phép, trên máy thử), máy trạm mất kết nối/quay lại, đăng nhập quản
  trị, cập nhật định nghĩa. Tối thiểu 3 dòng/loại.

### Máy chủ

- [ ] **Windows MSSQL + máy chủ quản trị** — đăng nhập đúng/sai (Event
  4624/4625), tạo/xóa tài khoản thử, đổi quyền, khởi động/dừng dịch vụ,
  Event 1102 chỉ ghi nhận định dạng từ tài liệu/mẫu lịch sử — **không xóa
  log thật để lấy mẫu**. GĐ0 xuất file Event Log hoặc trỏ syslog; agent
  cài ở GĐ1. Tối thiểu 5 dòng/loại.
- [ ] **Linux Lưu chiểu / PSI-SI** — SSH đúng/sai, sudo, tạo/xóa user thử,
  khởi động/dừng dịch vụ thử, Docker container start/stop (Lưu chiểu).
  Tối thiểu 5 dòng/loại.

### Mạng

- [ ] **Cisco switch/router** — đăng nhập đúng/sai, vào chế độ cấu hình,
  đổi cấu hình thử trên cổng dự phòng rồi hoàn nguyên, cổng up/down,
  cảnh báo phần cứng nếu có mẫu lịch sử. Tối thiểu 3 dòng/loại.

### Headend và CA (người phụ trách thiết bị đi cùng, ngoài giờ cao điểm)

- [ ] **NMX** — chỉ **xuất file Windows Event Log**, không cài agent ở GĐ0:
  đăng nhập đúng/sai, sự kiện ứng dụng NMX (đổi cấu hình Mux/StatMux trong
  lịch sử vận hành, cảnh báo thiết bị), khởi động lại dịch vụ trong lịch
  sử. Ghi rõ Windows Server 2012 hay 2012 R2 và có snapshot/clone không.
  Tối thiểu 5 dòng/loại nếu lịch sử có.
- [ ] **Mux ProStream** — đăng nhập đúng/sai, đổi cấu hình (mẫu lịch sử
  hoặc trên cấu hình dự phòng được phép), cảnh báo mất tín hiệu/thiết bị,
  khởi động lại. Ghi rõ gửi syslog TCP hay UDP. Tối thiểu 3 dòng/loại.
- [ ] **Encoder Electra X2** — đăng nhập, đổi tham số mã hóa (mẫu lịch sử/
  kênh dự phòng), cảnh báo mất đầu vào, khởi động lại. Tối thiểu 3 dòng/loại.
- [ ] **IRD ProView 7100** — trap cảnh báo tín hiệu, đăng nhập/đổi cấu hình
  nếu có syslog, khởi động lại. Ghi rõ OID trap và varbind đi kèm.
  Tối thiểu 3 trap/loại.
- [ ] **CA Irdeto / ViCAS / Sumavision** (từng hệ riêng) — đăng nhập quản
  trị đúng/sai, tạo/sửa quyền thuê bao thử, đổi cấu hình CA (mẫu lịch sử,
  không thao tác trên hệ đang phát), xuất audit log. Qua đầu mối CA nếu
  cần. Tối thiểu 3 dòng/loại/hệ, ghi rõ định dạng audit (syslog hay file).

### Uplink và giám sát vận hành

- [ ] **Comtech / CPI TWTA / Glowlink / ACU anten** (từng thiết bị) —
  trap cảnh báo (mất khóa, công suất, nhiệt độ, anten lệch), đăng nhập/
  đổi tham số nếu có syslog (mẫu lịch sử, không đổi tần số/công suất để
  lấy mẫu). Ghi OID + varbind + community/SNMPv3 hỗ trợ. Tối thiểu
  3 trap/loại/thiết bị.
- [ ] **Dataminer** — cảnh báo mất tín hiệu, cảnh báo khôi phục, đăng nhập
  người dùng, đổi cấu hình phần tử thử. Đối chiếu một cảnh báo Dataminer
  với log thiết bị tương ứng để chuẩn bị nối hai nguồn ở phase sau.
  Tối thiểu 3 dòng/loại.
- [ ] **NAS/Samba** — đăng nhập đúng/sai, truy cập/xóa file thử trong thư
  mục thử, đổi quyền chia sẻ thử. Tối thiểu 3 dòng/loại.
- [ ] **Trạm Khánh Hòa** (nếu kịp ở GĐ0, không thì GĐ3) — một nguồn tại
  trạm gửi qua collector, ngắt kênh thử có kiểm soát và đếm sự kiện hai
  đầu khi nối lại, độ lệch giờ trạm so với Hà Nội. Tối thiểu 1 chu trình
  ngắt/nối đầy đủ.

## Làm sạch mẫu trước khi đưa vào repo

Mẫu đưa vào repo làm dữ liệu thử decoder phải qua các bước sau, người lấy
mẫu tự kiểm tra và ký vào checklist:

- [ ] Thay IP thật (nội bộ và công cộng của đơn vị) bằng IP mẫu nhất quán
  (vd 10.0.9.50, 198.51.100.23) — giữ nguyên quan hệ nguồn/đích trong mẫu.
- [ ] Thay tên tài khoản thật bằng tên mẫu (vd `admin`, `tran.b`), tên máy
  thật bằng tên mẫu; giữ nguyên định dạng trường.
- [ ] Xóa mọi mật khẩu, khóa, token, community string, số thuê bao/thẻ CA
  thật, khóa giải mã — mẫu chứa các thứ này thì không đưa vào repo, chỉ
  giữ trong hồ sơ GĐ0 ngoài repo.
- [ ] Giữ nguyên cấu trúc dòng log: không thêm/bớt trường, không đổi thứ tự
  trường, không dịch thông điệp — decoder viết theo cấu trúc thật.
- [ ] Đặt tên file mẫu theo nguồn + sự kiện, vd
  `mau-log/electra-x2-dang-nhap-sai.log`, kèm ghi chú thiết bị/firmware/
  cách thu ở đầu file dạng comment nếu định dạng cho phép, hoặc file
  README cùng thư mục.
- [ ] Rà lại lần cuối bằng tìm kiếm chuỗi nhạy cảm (dải IP thật của đơn vị,
  tên tài khoản thật) trên toàn thư mục mẫu trước khi commit.
