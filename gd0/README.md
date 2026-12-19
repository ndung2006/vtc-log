# Collector tạm GĐ0 — đo tải thật và lấy mẫu log

Bộ thu tối thiểu chạy trên một máy Linux tạm bất kỳ: chỉ `syslog-ng` +
`snmptrapd`, ghi log gốc theo ngày/nguồn kèm bản envelope, **không có
Wazuh, không forward đi đâu**. Kế hoạch đo đầy đủ, trình tự trỏ nguồn theo
đợt và tiêu chí đạt: `docs/gd0-do-log.md`. Checklist lấy mẫu từng thiết bị:
`docs/checklist-mau-log.md`.

Khác `collector-kh/`: collector Khánh Hòa là bản thu nhỏ của hệ chính tại
trạm (ghi raw cục bộ + đệm đĩa + đẩy TLS về log-hn-01, chạy lâu dài).
Collector GĐ0 này đặt tại Hà Nội, chỉ sống trong đợt đo 10–14 ngày, không
đẩy đi đâu, thu xong thu hồi máy và xóa dữ liệu theo quy trình ở cuối file.

## Chuẩn bị máy thu tạm

- Linux bất kỳ còn hỗ trợ, Docker Engine + Compose v2, NTP đồng bộ về hệ
  thống thời gian Headend (lệch giờ làm sai số đo và mẫu log).
- Đĩa trống: ước theo công thức ở `docs/gd0-do-log.md` mục máy thu tạm;
  chưa biết eps thì để tối thiểu 200 GB trống và theo dõi dung lượng hằng
  ngày, cảnh báo tay khi quá 70%.
- Vị trí mạng: trong VLAN quản trị hoặc VLAN thu log, thiết bị nguồn tới
  được; máy tạm **không** mở ra Internet, không cài phần mềm remote,
  SSH chỉ từ vùng quản trị/VPN, tài khoản riêng cho người phụ trách.
- Tường lửa host + FortiGate: chỉ mở 514/udp+tcp, 6514/tcp, 162/udp từ các
  dải nguồn đã khai trong inventory. Không mở 514/162 cho toàn mạng nội bộ
  "cho tiện" — máy tạm nhận log chứa IP/tài khoản, là điểm nhạy cảm.

## Chạy

```
cd gd0
# 1. Chứng chỉ TLS cho cổng 6514 (tự ký, chỉ dùng đợt đo; thiết bị gửi TLS
#    cần tin CA này — phối hợp người phụ trách thiết bị trước khi bật TLS).
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 60 \
  -keyout certs/ca.key -out certs/ca.crt -subj "/CN=vtc-log-gd0-ca"
openssl req -newkey rsa:2048 -nodes \
  -keyout certs/server.key -out /tmp/gd0-server.csr -subj "/CN=log-gd0"
openssl x509 -req -in /tmp/gd0-server.csr -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -days 60 -out certs/server.crt
chmod 600 certs/*.key
# 2. Điền IP thật vào filter trong syslog-ng.conf (hiện là placeholder
#    khớp inventory/thiet-bi.csv) và community/SNMPv3 trong
#    ../config/snmptrapd/snmptrapd.conf.
# 3. Kiểm chứng cú pháp rồi chạy:
docker compose run --rm syslog-ng syslog-ng -s -f /etc/syslog-ng/syslog-ng.conf
docker compose up -d
docker compose ps
```

Raw ghi vào `./raw/<năm>/<tháng>/<ngày>/<nguồn>.log` (đổi bằng
`GD0_RAW_DIR` trong `.env` cạnh file compose nếu để ổ riêng), bản envelope
`<nguồn>.envelope.log` cùng thư mục, thống kê syslog-ng ở `raw/stats/`.

## Trỏ thiết bị đầu tiên và kiểm tra log về

Theo đợt trong `docs/gd0-do-log.md` (đợt 1: FortiGate + OpenVPN + 2 máy
chủ). Ví dụ kiểm tra nhanh sau khi trỏ một nguồn:

```
# Log đã về chưa, đúng file nguồn chưa:
ls -l raw/$(date +%Y/%m/%d)/
tail -n 5 raw/$(date +%Y/%m/%d)/fortigate-100d.log
tail -n 5 raw/$(date +%Y/%m/%d)/fortigate-100d.envelope.log
# Nguồn lạ chưa khai inventory:
tail -n 20 raw/$(date +%Y/%m/%d)/unknown.log
# Đếm nhanh sự kiện hôm nay theo nguồn:
wc -l raw/$(date +%Y/%m/%d)/*.log
```

Chỉ bật **gửi** syslog trên thiết bị, không đổi tham số phát sóng/CA/uplink;
mỗi thiết bị ghi lại cấu hình cũ và cách tắt gửi log (đường lùi) trước khi
thao tác. Thiết bị CA/NMX/uplink: người phụ trách thiết bị đi cùng, không
thao tác giờ cao điểm, không cài agent/phần mềm lên NMX ở GĐ0.

## Phân tích sau đo

```
python3 ../scripts/measure_eps.py --raw-dir ./raw \
    --out-md gd0-bao-cao.md --out-csv gd0-eps.csv
```

## Dừng và thu hồi

1. Tắt gửi log trên từng thiết bị theo đường lùi đã ghi, hoặc trỏ thẳng về
   log-hn-01 khi hệ chính sẵn sàng (không để thiết bị gửi vào máy đã tắt).
2. `docker compose down`, sao lưu thư mục `raw/` + báo cáo đo về nơi lưu hồ
   sơ GĐ0 (kiểm tra hash khi chép), mẫu log đã làm sạch mới đưa vào repo.
3. Xóa raw, chứng chỉ và container/image trên máy tạm; thu hồi IP/quyền
   tường lửa đã mở cho máy tạm; ghi biên bản thu hồi vào hồ sơ GĐ0.
   Máy tạm từng giữ log chứa IP/tài khoản nội bộ nên không chuyển sang
   mục đích khác khi chưa xóa sạch dữ liệu đợt đo.
