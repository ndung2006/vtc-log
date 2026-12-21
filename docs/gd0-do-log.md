# Kế hoạch GĐ0 — đo tải log thật và lấy mẫu log thiết bị

GĐ0 chạy trước khi chốt phần cứng máy mới log-hn-01. Dùng một máy thu tạm
chạy collector trong `gd0/` (chỉ syslog-ng + snmptrapd, không Wazuh), trỏ
nguồn log vào theo đợt, đo tối thiểu 7 ngày và lấy mẫu log từng loại thiết
bị. Tài liệu đi kèm: `gd0/README.md` (chạy collector tạm),
`docs/checklist-mau-log.md` (checklist lấy mẫu từng nhóm thiết bị),
`scripts/measure_eps.py` (phân tích số đo).

## 1. Mục tiêu và 3 quyết định đầu ra

GĐ0 không dựng hệ thống chính thức; GĐ0 trả lời bằng số liệu thật ba câu
hỏi đang là ước lượng trong thiết kế:

| # | Quyết định phải chốt sau GĐ0 | Số liệu quyết định |
|---|---|---|
| a | Dung lượng SSD chỉ mục, HDD log gốc, RAM/heap indexer của máy mới | eps trung bình/đỉnh từng nguồn, byte/sự kiện, tỉ lệ nén gz đo thật |
| b | Bật traffic log FortiGate ở vùng nào (chỉ vùng quản trị + CSDL như thiết kế, hay mở rộng) | eps và GB/ngày riêng của FortiGate khi bật từng loại nhật ký |
| c | Ngưỡng im lặng riêng từng nguồn (luật 11) và decoder cho thiết bị broadcast/CA | Khoảng lặng dài nhất bình thường từng nguồn; mẫu log thật từng loại thiết bị |

Đầu ra bàn giao ở mục 8. Chưa đủ số liệu cho một trong ba quyết định thì
chưa chốt cấu hình máy mới — mua máy theo ước lượng 200 eps trong thiết kế
là rủi ro chính GĐ0 phải loại bỏ.

## 2. Máy thu tạm

- **Máy**: Linux bất kỳ còn được hỗ trợ (máy ảo hoặc máy vật lý sẵn có),
  Docker Engine + Compose v2. Không cần cấu hình mạnh: 2–4 vCPU, 4–8 GB
  RAM đủ cho syslog-ng ở quy mô đo; nút thắt là đĩa và mạng, không phải CPU.
- **Đĩa trống**: ước trước bằng công thức
  `GB cần ≈ eps dự kiến × byte/sự kiện × 86.400 × số ngày đo × 2`
  (hệ số 2 vì ghi cả raw + envelope, chưa nén trong đợt đo).
  Ví dụ thiết kế 200 eps × 500 byte × 14 ngày × 2 ≈ 484 GB — nếu chưa biết
  eps, để tối thiểu 200 GB trống, theo dõi dung lượng hằng ngày và xử lý
  trước khi quá 70% (nén/xóa ngày cũ đã phân tích, hoặc gắn thêm ổ).
  Đĩa đầy giữa đợt đo làm mất số liệu đúng giờ cao điểm, là lỗi phải tránh
  nhất của GĐ0.
- **Thời gian**: NTP đồng bộ về hệ thống đồng bộ thời gian của Headend,
  kiểm tra lệch ≤ 2 giây trước khi trỏ nguồn đầu tiên và ghi lại độ lệch
  của từng nguồn khi lấy mẫu (mục 5).
- **Vị trí mạng**: VLAN quản trị hoặc VLAN thu log riêng, các dải nguồn
  trong `inventory/thiet-bi.csv` tới được máy tạm. IP tĩnh, ghi vào
  inventory bản làm việc của đợt đo.
- **Cổng mở**: 514/udp+tcp, 6514/tcp, 162/udp — **chỉ từ các dải nguồn đã
  khai**, chặn bằng tường lửa host và FortiGate. SSH chỉ từ vùng quản trị
  10.0.9.0/24/VPN. Không cổng nào ra Internet.
- **Không thành điểm mù bảo mật**: máy tạm giữ log chứa IP/tài khoản nội
  bộ nên áp cùng kỷ luật như máy log chính ở mức tối thiểu — tài khoản
  riêng cho người phụ trách, SSH bằng khóa, không phần mềm remote, vá hệ
  điều hành trước khi chạy, thư mục raw quyền 0750. Thu xong thu hồi và
  xóa dữ liệu theo `gd0/README.md`, không để máy tạm chạy quên sau đợt đo.

## 3. An toàn vận hành phát sóng (áp dụng mọi đợt)

- Chỉ bật **gửi** syslog/SNMP trap trên thiết bị; không đổi tham số phát
  sóng, Mux/StatMux, CA, điều chế, tần số, công suất UPC trong GĐ0.
- Không thao tác cấu hình thiết bị Headend/CA/uplink vào giờ cao điểm phát
  sóng; chọn cửa sổ thấp điểm và có người phụ trách thiết bị đi cùng.
- Trước khi thao tác từng thiết bị: ghi lại cấu hình gửi log hiện tại và
  **đường lùi** (lệnh tắt gửi log/trỏ về đích cũ) vào phiếu đợt đo. Thiết
  bị có dấu hiệu bất thường sau khi bật gửi log thì lùi ngay, ghi lại hiện
  tượng, không cố giữ để lấy số.
- **Không cài agent/phần mềm lên NMX ở GĐ0** (máy điều khiển Mux, Windows
  Server 2012): chỉ xuất file Windows Event Log để lấy mẫu. Agent 4.x thử
  trên bản clone ở GĐ1 như đã chốt.
- Máy XP/2003 (UPC): không cài gì, thu phía mạng (FortiGate/F-DDH) như
  thiết kế.
- Mỗi thay đổi trên thiết bị ghi vào nhật ký đợt đo: ai, lúc nào, thiết bị,
  thay đổi gì, đường lùi. Nhật ký này là một phần hồ sơ GĐ0.

## 4. Trình tự trỏ nguồn theo đợt

Trỏ theo đợt, đợt sau chỉ bắt đầu khi đợt trước đạt tiêu chí. Lý do: lỗi
cấu hình/lượng log bất thường của một nhóm không làm ngập số đo của nhóm
khác, và đội trực xử lý được từng nhóm một.

| Đợt | Nguồn | Ai thao tác | Kiểm tra log về | Tiêu chí đạt để sang đợt sau |
|---|---|---|---|---|
| 1 | FortiGate 100D, OpenVPN, 2 máy chủ (Windows MSSQL/quản trị hoặc Linux Lưu chiểu — máy chủ ở GĐ0 trỏ syslog/journald xuất ra, chưa cài agent hàng loạt) | KTCN chủ trì, người phụ trách FortiGate/VPN đi cùng | Trong 15 phút sau khi trỏ: có file đúng tên nguồn trong `raw/<ngày>/`, dòng log mới xuất hiện khi tạo sự kiện thử (đăng nhập VPN thử), envelope đúng IP nguồn | 24 giờ liên tục log về đều, không nguồn nào vào `unknown.log`, đĩa tăng đúng bậc dự kiến, không ảnh hưởng vận hành |
| 2 | V2Secure WAF/NIPS/NAC (chuyển tiếp), Symantec SEPM, F-DDH BOX | KTCN + đầu mối V2Secure/FSI nếu cần phía hãng bật chuyển tiếp | Như đợt 1, cộng đối chiếu một sự kiện đã biết trên giao diện hãng với dòng log nhận được | 24 giờ log về đều; xác nhận được F-DDH/V2Secure gửi TCP hay chỉ UDP |
| 3 | Headend/CA: Electra X2, ProView 7100, ProStream, CA Irdeto/ViCAS/Sumavision; NMX chỉ xuất Event Log lấy mẫu | Người phụ trách Headend/CA thao tác, KTCN giám sát; ngoài giờ cao điểm | Log/trap về trong 30 phút; kích hoạt sự kiện mẫu theo checklist (đăng nhập, đổi cấu hình thử trên kênh dự phòng nếu được phép) | Mẫu log đủ theo `docs/checklist-mau-log.md`; không sự cố phát sóng; ghi được thiết bị nào syslog TCP/TLS, nào chỉ UDP/trap |
| 4 | Uplink SNMP trap (Comtech, CPI TWTA, Glowlink, ACU anten), Cisco switch/router, Dataminer chuyển tiếp, NAS/Samba; Khánh Hòa nếu kênh và đầu mối trạm sẵn sàng | KTCN + người phụ trách uplink/trạm | Trap về thành dòng `SNMPTRAP` trong `snmp-trap.log`; Dataminer cảnh báo thử khớp hai đầu | Đủ nguồn ưu tiên 1–2 đã trỏ; nguồn ưu tiên 3 nào chưa kịp thì ghi rõ lý do và kế hoạch bổ sung ở GĐ2 |

Ghi chú từng đợt:

- **Đợt 1** quyết định phần lớn dung lượng (FortiGate là nguồn lớn nhất
  tiềm năng). Bật nhật ký FortiGate theo từng loại và đo riêng: đầu tiên
  sự kiện hệ thống/quản trị/VPN/chặn; traffic log được phép chỉ bật cho
  vùng quản trị + CSDL như thiết kế, đo 24 giờ rồi mới cân nhắc mở thêm
  vùng — mỗi lần mở thêm là một mốc đo riêng, ghi rõ giờ bật để tách số.
- **Đợt 2** phụ thuộc bên ngoài (V2Secure, FSI): đặt lịch với đầu mối hãng
  ngay từ ngày đầu GĐ0, không chờ tới lượt mới liên hệ.
- **Đợt 3** rủi ro vận hành cao nhất, số lượng log thường nhỏ: mục tiêu
  chính là mẫu log cho decoder, không phải eps. Không ép thiết bị phát
  sinh sự kiện nguy hiểm để lấy mẫu; sự kiện nào không kích hoạt an toàn
  được thì ghi "chưa có mẫu" trong checklist.
- **Đợt 4** Khánh Hòa: nếu trạm chưa sẵn sàng, GĐ0 vẫn kết thúc được;
  collector trạm đo riêng ở GĐ3. Không để Khánh Hòa chặn tiến độ chốt máy.

## 5. Cách đo và chỉ số ghi lại

- **Thời gian đo**: tối thiểu **7 ngày liên tục** sau khi đợt 1–2 đã trỏ
  xong, gồm ít nhất một cuối tuần và các giờ cao điểm phát sóng thường
  ngày. Lịch mẫu 10–14 ngày ở mục 7 tính cả thời gian trỏ từng đợt.
- **Chỉ số theo nguồn theo giờ** (từ `scripts/measure_eps.py` + ghi tay):
  eps trung bình, eps đỉnh theo giờ, eps đỉnh theo phút, byte/sự kiện
  trung bình, GB/ngày, tỉ lệ nén gz đo thật.
- **Độ lệch giờ nguồn**: so dấu thời gian trong log với `received_at` trong
  envelope cho vài sự kiện mỗi nguồn; ghi lệch lớn nhất. Nguồn lệch > 2
  giây: ghi vào inventory để xử lý NTP trước GĐ1, số eps đỉnh của nguồn đó
  coi là kém tin cậy.
- **Mất gói UDP**: nguồn UDP quan trọng thì đối chiếu đếm hai đầu nếu
  thiết bị có bộ đếm gửi (hoặc so với thống kê `raw/stats/` của syslog-ng);
  không đối chiếu được thì ghi rõ "chưa đo mất gói" và ưu tiên chuyển
  nguồn đó sang TCP/TLS ở hệ chính.
- **Khoảng lặng bình thường**: từ raw, tính khoảng trống dài nhất không có
  sự kiện của từng nguồn trong 7 ngày (đặc biệt ban đêm/cuối tuần) — đây là
  căn cứ đặt `nguong_im_lang_phut`: ngưỡng đề xuất = khoảng lặng dài nhất
  bình thường × 2, tối thiểu 15 phút cho nguồn ưu tiên 1; thiết bị chỉ ghi
  log khi có sự kiện thì ngưỡng dài + ping/SNMP poll như thiết kế.
- **Sự kiện bất thường trong đợt đo** (sự cố thật, bảo trì, đổi cấu hình):
  ghi vào nhật ký đợt đo kèm thời gian, để khi phân tích tách được đỉnh
  eps do sự cố với đỉnh giờ cao điểm thường ngày.

### Công thức quy đổi dung lượng

```
GB thô/ngày        = eps trung bình × byte/sự kiện × 86.400 / 10^9
Log gốc nén 12 th. = GB thô/ngày × tỉ lệ nén gz × 365 × hệ số dự phòng
Chỉ mục archives   = GB thô/ngày × hệ số index × 30 × hệ số dự phòng
Chỉ mục alerts     = GB thô/ngày × tỉ lệ alert × hệ số index × 90 × dự phòng
```

Mặc định `measure_eps.py`: tỉ lệ alert 2%, hệ số index 1,3, dự phòng ×1,5.
Ví dụ với số thiết kế (200 eps, 500 byte, nén còn 1/10): thô 8,6 GB/ngày →
log gốc nén 12 tháng ≈ 473 GB, archives 30 ngày ≈ 505 GB, alerts 90 ngày
≈ 30 GB, tổng SSD chỉ mục ≈ 535 GB. Số thật thay vào khi có kết quả đo;
tỉ lệ alert thật chỉ biết khi Wazuh chạy ở GĐ1 nên giữ dự phòng và ghi rõ
giả định trong báo cáo.

## 6. Phân công

| Vai | Việc |
|---|---|
| Phòng KTCN (chủ trì) | Máy thu tạm, cấu hình collector, lịch đợt, phân tích số đo, báo cáo GĐ0, khuyến nghị máy mới |
| Đội trực | Theo dõi log về hằng ca, ghi nhật ký đợt đo, báo ngay khi nguồn im lặng bất thường hoặc đĩa tăng nhanh |
| Người phụ trách từng thiết bị | Thao tác bật gửi log trên thiết bị của mình, xác nhận đường lùi, đi cùng khi lấy mẫu Headend/CA/uplink |
| Đầu mối hãng (V2Secure/FSI/CA) | Bật chuyển tiếp log phía hãng ở đợt 2–3 theo lịch đã hẹn |
| Lãnh đạo phòng KTCN | Duyệt cửa sổ thao tác thiết bị nhạy cảm, nhận báo cáo và chốt 3 quyết định đầu ra |

## 7. Lịch mẫu 10–14 ngày

| Ngày | Việc |
|---|---|
| 1 | Dựng máy thu tạm, NTP, tường lửa, chứng chỉ TLS; kiểm tra collector bằng log thử; hẹn lịch đầu mối hãng đợt 2–3 |
| 2 | Đợt 1: trỏ FortiGate (chưa traffic log diện rộng) + OpenVPN; kiểm tra log về |
| 3 | Đợt 1 tiếp: 2 máy chủ; bật traffic log FortiGate vùng quản trị + CSDL, ghi mốc giờ |
| 4 | Đợt 2: V2Secure, Symantec SEPM, F-DDH theo lịch hãng |
| 5 | Rà `unknown.log`, bổ sung inventory/filter; kiểm tra dung lượng đĩa và độ lệch giờ các nguồn đã trỏ |
| 6–7 | Đợt 3: Headend/CA ngoài giờ cao điểm, lấy mẫu theo checklist; NMX xuất Event Log |
| 8 | Đợt 4: uplink trap, Cisco, Dataminer, NAS/Samba; Khánh Hòa nếu sẵn sàng |
| 9–13 | Đo liên tục đủ 7 ngày từ khi đợt 1–2 ổn định (gồm cuối tuần); đội trực ghi nhật ký, không đổi cấu hình gửi log trừ khi sự cố |
| 14 | Chạy `measure_eps.py`, đối chiếu mất gói/độ lệch giờ, viết báo cáo + khuyến nghị máy mới, trình lãnh đạo phòng chốt 3 quyết định |

Lịch co giãn theo lịch hãng và cửa sổ vận hành; nguyên tắc không đổi:
đủ 7 ngày đo sau khi nguồn chính đã trỏ, có cuối tuần, có giờ cao điểm.

## 8. Đầu ra bàn giao GĐ0

- [ ] Bảng eps theo nguồn (trung bình/đỉnh giờ/đỉnh phút, byte/sự kiện,
      GB/ngày) từ `measure_eps.py` — file markdown + CSV kèm báo cáo.
- [ ] `inventory/thiet-bi.csv` bản IP thật: IP, vùng mạng, cách thu thật
      (syslog TCP/TLS/UDP, SNMP trap, agent, xuất file), trạng thái từng
      nguồn; filter syslog-ng khớp IP thật.
- [ ] Thư mục mẫu log từng loại thiết bị theo `docs/checklist-mau-log.md`,
      đã làm sạch thông tin nhạy cảm trước khi đưa vào repo.
- [ ] Bảng ngưỡng im lặng đề xuất từng nguồn kèm căn cứ khoảng lặng đo được.
- [ ] Khuyến nghị cấu hình máy mới log-hn-01: SSD chỉ mục, HDD log gốc,
      RAM/heap indexer, kèm giả định (tỉ lệ alert, dự phòng) và độ nhạy
      nếu bật thêm traffic log FortiGate.
- [ ] Quyết định traffic log FortiGate theo vùng, ghi rõ eps/GB tăng thêm
      của từng phương án.
- [ ] Nhật ký đợt đo + biên bản thu hồi máy tạm.

## 9. Rủi ro và cách xử lý

| Rủi ro | Xử lý |
|---|---|
| Đĩa máy tạm đầy giữa đợt đo | Theo dõi hằng ngày, cảnh báo tay 70%, nén ngày cũ đã phân tích; không xóa raw chưa phân tích |
| Bật gửi log làm thiết bị chậm/ảnh hưởng phát sóng | Đường lùi ghi sẵn, thao tác ngoài cao điểm, lùi ngay khi bất thường |
| Hãng chậm bật chuyển tiếp (đợt 2–3) | Hẹn lịch ngày đầu; GĐ0 kết thúc theo nguồn đã đo, nguồn thiếu ghi rõ và đo bổ sung ở GĐ2 |
| Nguồn UDP mất gói làm eps thấp giả | Đối chiếu đếm hai đầu/stats syslog-ng; ghi rõ nguồn chưa đo được mất gói |
| Mẫu log chứa IP/tài khoản thật lọt vào repo | Làm sạch theo checklist trước khi commit; raw đợt đo không vào git |
| Máy tạm bị quên sau đợt đo thành điểm mù | Biên bản thu hồi là đầu ra bắt buộc; tắt cổng tường lửa đã mở |

## Dashboard GĐ0 (chốt 21/12/2026)
ISM giai đoạn phát triển đặt 7 ngày cho cả alerts/archives (tham số
RETENTION_ALERTS_DAYS/RETENTION_ARCHIVES_DAYS, đổi 90/30 sau khi pháp
chế xác nhận chỉ sửa một con số). Telegram để sau GĐ0; lúc nối chỉ bật
trước luật 9 (xóa log máy nguồn) và luật 6 (F-DDH chặn kết nối độc hại).
Báo cáo số liệu cuối đợt: scripts/gd0-report.py trả lời eps theo
nguồn/giờ + giờ cao điểm, sự kiện/ngày theo nguồn, khoảng im lặng dài
nhất, tỷ lệ không tách được trường, độ lệch giờ thiết bị.
