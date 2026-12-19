# Hệ thống lưu log tập trung VTC Digital — khung repo (skeleton)

log ATTT for VTC Digital

> Trạng thái: **khung cấu hình + test log giả lập offline** (dựng 19/12/2026).
> Chưa phải hệ thống chạy thật: chưa dựng trên máy thật, chưa kiểm chứng tag/digest
> image, chưa nối nguồn log thật. Việc còn lại ở GĐ0/GĐ1 xem cuối file này.

## Kiến trúc

Nguyên tắc: log gốc tách khỏi chỉ mục. Mất chỉ mục thì dựng lại từ log gốc.
Mọi cấu hình khai báo bằng file trong repo này, quản lý phiên bản bằng git nội bộ.
Không cổng nào mở ra Internet; container duy nhất được ra ngoài là `alert-relay`
(chỉ HTTPS tới `api.telegram.org`, chặn bằng luật FortiGate theo FQDN).

```
Thiết bị Hà Nội ──syslog UDP/TCP 514, TLS 6514──┐
SNMP trap ──UDP 162──> snmptrapd ──syslog 514──┤
Collector Khánh Hòa ──TLS 6514 (store-and-forward)──┤
                                                    ▼
                                              syslog-ng (K1 thu nhận)
                                                │              │
                          ghi nguyên văn        │              │ chèn envelope
                          /raw/<năm>/<tháng>/   │              │ VTC1 device_id=… source_ip=…
                          <ngày>/<nguồn>.log    │              │ received_at=… | <log gốc>
                                                ▼              ▼
                                        K2 log gốc      Wazuh manager (K3/K5)
                                        (HDD riêng,     decoder + 12 luật cảnh báo
                                         chattr +i)          │            │
Agent Windows/Linux/NMX ──1514/1515──────────────────────────┘            │
   (archives.json đóng gói hằng ngày vào /raw/agent/, băm chung manifest)  │
                                                              ┌────────────┴───────────┐
                                                              ▼                        ▼
                                                   Wazuh indexer (K4)        alert-relay ──> Telegram
                                                   alerts 90 ngày            (tên luật/mức/
                                                   archives 14–30 ngày        thiết bị/thời gian)
                                                              │
                                                   Wazuh dashboard (K6/K10)
                                                   sau nginx 443, allowlist
                                                   vùng quản trị 10.0.9.0/24

integrity (K7): manifest SHA-256 hằng ngày, chuỗi băm, gửi hash ra ngoài làm neo;
                ký số theo tuần/tháng bằng khóa offline.
backup (K8):    restic append-only → NAS Hà Nội + bản ngoài site (Khánh Hòa).
node-exporter (K9): tự giám sát đĩa/container; nguồn im lặng theo ngưỡng riêng.
```

Thời hạn lưu (đề xuất, chờ pháp chế chốt cho hệ thống cấp độ 3, đổi bằng tham số):
chỉ mục cảnh báo 90 ngày, chỉ mục toàn bộ sự kiện (archives) 14–30 ngày,
log gốc tối thiểu 12 tháng. Tìm kiếm nhanh trên hai chỉ mục; log gốc tìm bằng
`scripts/export_logs.py`.

## Cấu trúc repo

```
docker-compose.yml            log-hn-01: syslog-ng, snmptrapd, wazuh.manager/indexer/
                              dashboard, proxy nginx, integrity, backup, alert-relay,
                              node-exporter. Mạng ingest / core (internal) / admin / backup.
.env.example                  biến phiên bản image + đường dẫn dữ liệu (copy thành .env)
config/syslog-ng/             thu nhận, ghi raw, envelope, forward có disk-buffer
config/wazuh/decoders/        decoder envelope VTC + FortiGate + OpenVPN mẫu
config/wazuh/rules/           khung 12 luật cảnh báo (id 100000+)
config/wazuh/manager-ossec-fragment.xml   đoạn ossec.conf cần merge vào manager
config/snmptrapd/             nhận trap, handler chuyển thành syslog vào syslog-ng
config/nginx/                 reverse proxy HTTPS dashboard + allowlist quản trị
config/integrity/             container cron chạy manifest hằng ngày
config/alert-relay/           gửi cảnh báo Telegram (egress duy nhất)
inventory/thiet-bi.csv        danh mục nguồn log (IP hiện là placeholder!)
scripts/                      giả lập log, manifest, đóng gói archives agent,
                              xuất log điều tra, test pipeline offline
collector-kh/                 compose + syslog-ng cho trạm Khánh Hòa
docs/quy-trinh.md             3 quy trình vận hành + việc ngày/tuần/tháng
docs/phan-quyen-dang-nhap.md  giao diện quản lý, đăng nhập, ma trận 3 vai
```

## Chạy test giả lập (offline, không cần docker)

```
python3 scripts/test_pipeline.py
```

Test sinh log giả lập FortiGate/OpenVPN/Windows/NMX/Electra X2/ProView/SNMP vào
thư mục tạm, kiểm tra envelope giữ IP nguồn/thiết bị, regex decoder khớp mẫu,
luật đăng nhập sai ≥5 lần/5 phút kích hoạt, manifest tạo + verify OK, sửa 1 byte
thì verify FAIL, đóng gói archives agent, xuất log tìm thấy IP mẫu.
Sinh log mẫu để xem tay: `python3 scripts/simulate_logs.py --out /tmp/raw-test`.

## Dựng lại từ đầu trên log-hn-01 (GĐ1, máy mới riêng trong VLAN quản trị)

Hệ thống dựng trên **máy mới riêng**, không dùng chung máy có sẵn và không đặt
chung host Coolify đang chạy VTC ANY ra Internet. Mọi thông số máy (giới hạn
RAM/CPU từng container, heap indexer, đường dẫn ổ) là biến trong `.env`, mặc
định theo máy mục tiêu 8–16 vCPU / 32 GB RAM, SSD chỉ mục 1–2 TB + HDD log gốc
4–8 TB — **chỉnh theo cấu hình máy thật khi bàn giao**.

1. Chuẩn bị host từ máy trắng:
   - Cài Ubuntu Server LTS (bản LTS hiện hành khi bàn giao), cập nhật gói,
     đặt hostname `log-hn-01`, IP tĩnh trong VLAN quản trị.
   - Tạo user quản trị riêng (không dùng root), cài khóa SSH công khai của
     người phụ trách; trong `sshd_config` đặt `PermitRootLogin no` và
     `PasswordAuthentication no`; chỉ mở SSH từ vùng quản trị/VPN.
   - Cài Docker Engine + Compose v2 từ kho chính thức Docker; thêm user quản
     trị vào nhóm `docker` (lưu ý: quyền docker tương đương root trên host,
     chỉ người phụ trách phòng KTCN có tài khoản này, bật 2FA cho VPN).
   - Phân vùng/mount ổ dữ liệu tách khỏi ổ hệ điều hành: SSD vào `/data/index`,
     HDD vào `/data/raw`, khai trong `/etc/fstab` theo UUID; tạo thêm
     `/data/manifest`, `/data/certs`, `/data/wazuh/etc`, `/data/wazuh/logs`;
     đặt quyền thư mục 0750. Ổ log gốc không dùng chung với ổ hệ điều hành để
     log đầy không làm sập máy.
   - Đặt `vm.max_map_count=262144` trong `/etc/sysctl.d/99-wazuh.conf` rồi
     `sysctl --system` (yêu cầu của Wazuh indexer/OpenSearch).
   - NTP: cài chrony, trỏ về hệ thống đồng bộ thời gian của Headend; kiểm tra
     lệch giờ ≤ 2 giây so với nguồn log (lệch giờ làm sai chuỗi sự kiện điều tra).
   - Tường lửa host + FortiGate: chỉ mở cổng thu (514/udp+tcp, 6514, 162/udp,
     1514, 1515) từ các dải nguồn đã khai trong inventory, 443 và SSH chỉ từ
     vùng quản trị 10.0.9.0/24/VPN; egress duy nhất là alert-relay tới
     `api.telegram.org`. Không cài phần mềm remote lên máy này.
   - Log của chính Docker dùng driver `local` xoay vòng (đã khai trong compose)
     để không làm đầy ổ hệ điều hành.
2. Kiểm chứng tag image thật trên Docker Hub cho từng biến trong `.env.example`
   (Wazuh dòng 4.x, syslog-ng, nginx, restic, node-exporter, alpine), điền phiên
   bản cụ thể và ghim thêm digest (`image:tag@sha256:…`) trong `docker-compose.yml`.
   Không dùng `latest`. Agent trên NMX (Windows Server 2012) ghim dòng 4.x,
   thử trên bản clone trước khi cài máy thật.
3. Sinh chứng chỉ Wazuh một lần bằng công cụ của bộ wazuh-docker (single-node)
   vào `/data/certs`, bind mount cho manager/indexer/dashboard. Sinh chứng chỉ
   TLS cho syslog-ng (6514) và nginx (443, chứng chỉ nội bộ).
4. `cp .env.example .env`, điền mật khẩu indexer/API, token bot Telegram,
   khóa restic. `.env` và `certs/` không vào git (đã có trong `.gitignore`).
5. Merge `config/wazuh/manager-ossec-fragment.xml` vào `ossec.conf` của manager
   (bật `logall_json`, nhận syslog TCP từ syslog-ng, integratord/alert-relay),
   gắn decoder/rules trong `config/wazuh/` vào volume etc của manager.
6. `docker compose up -d`, kiểm tra mọi container healthy, gửi log thử từ
   FortiGate, đăng nhập dashboard qua proxy, thử một cảnh báo Telegram,
   chạy `scripts/manifest.py` cho ngày đầu tiên.
7. Collector Khánh Hòa: copy `collector-kh/` lên log-kh-01, điền địa chỉ
   log-hn-01 + chứng chỉ TLS, `docker compose up -d`, thử ngắt kênh và đếm
   sự kiện hai đầu khi nối lại.
8. Cập nhật về sau: kéo git thủ công, xem diff, `docker compose up -d` trong
   cửa sổ bảo trì. Không auto-deploy, không tự cập nhật.

## Việc còn phải làm

GĐ0 (đo và lấy mẫu, trước khi chốt phần cứng):
- [ ] Dựng collector syslog-ng tạm, trỏ FortiGate + OpenVPN + vài thiết bị mẫu,
      đo sự kiện/giây giờ cao điểm, baseline từng nguồn (ngưỡng im lặng riêng).
- [ ] Thu mẫu log thật từng loại thiết bị broadcast/CA/uplink để viết decoder
      (Electra X2, ProView 7100, ProStream, NMX, Irdeto/ViCAS/Sumavision,
      Comtech/CPI/Glowlink/ACU, Dataminer) — mẫu trong repo hiện là giả lập.
- [ ] Điền IP thật vào `inventory/thiet-bi.csv` và các filter trong syslog-ng.conf.
- [ ] Xác nhận thiết bị nào gửi được syslog TCP/TLS, thiết bị nào chỉ UDP/SNMP trap.

GĐ1 (lát cắt dọc trên máy thật):
- [ ] Chốt cấu hình máy mới log-hn-01 (CPU/RAM/SSD/HDD) theo số đo GĐ0, đặt
      trong VLAN quản trị; chỉnh các biến thông số máy trong `.env` theo cấu
      hình thật khi bàn giao.
- [ ] Kiểm chứng tag + ghim digest mọi image; sinh cert; dựng compose thật.
- [ ] Nối 3 nguồn đầu (FortiGate, OpenVPN, 2 máy chủ), 3 luật đầu, Telegram relay.
- [ ] Kiểm chứng cú pháp syslog-ng.conf, decoder/rules bằng wazuh-logtest trên
      manager thật; chỉnh ossec.conf fragment theo phiên bản Wazuh đã ghim.
- [ ] Diễn tập khôi phục từ repo + sao lưu trên máy thử (mục tiêu ≤ 4 giờ).

Câu hỏi còn mở:
- Thời hạn lưu chính thức cho hệ thống cấp độ 3 (pháp chế/thẩm định xác nhận).
- NMX là Windows Server 2012 hay 2012 R2; có snapshot/clone để thử agent không.
- Cấu hình cụ thể của máy mới log-hn-01 và máy collector log-kh-01.
- V2Secure SIEM cho chuyển tiếp syslog hay API (chuẩn bị phase 2).
- Danh sách thành viên nhóm Telegram KTCN, có trực ca ngoài giờ không.
- Phân người cụ thể cho từng vai (xem/điều tra/quản trị, giữ khóa ký, duyệt xuất log).
