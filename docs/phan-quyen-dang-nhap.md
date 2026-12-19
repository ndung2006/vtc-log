# Giao diện quản lý, đăng nhập và phân quyền

Tài liệu này cụ thể hóa khối K6 (hiển thị, báo cáo) và K10 (truy cập, phân
quyền) trong thiết kế. Trạng thái: **mô tả đã đủ để dựng ở GĐ1/GĐ2, cấu hình
thật chưa làm** — repo hiện mới có khung nginx allowlist + tài khoản dịch vụ
nội bộ trong `.env.example`. Vai trò người dùng thật tạo trên dashboard khi
dựng máy, theo ma trận dưới đây.

## Giao diện quản lý

- Không tự viết giao diện riêng. Giao diện quản lý là **Wazuh dashboard**
  (tìm kiếm alerts/archives, dashboard theo nhóm thiết bị, quản lý agent,
  luật và decoder ở mức xem), đặt sau **nginx reverse proxy HTTPS 443**.
- Cổng 443 chỉ mở cho vùng quản trị `10.0.9.0/24` và dải VPN quản trị
  (allowlist trong `config/nginx/dashboard.conf` + luật FortiGate). Không
  cổng quản trị nào mở ra Internet; indexer 9200 và API manager 55000 không
  publish ra host, chỉ dùng trong mạng `core`.
- Chứng chỉ HTTPS là chứng chỉ nội bộ (domain nội bộ, ví dụ
  `log.vtcdigital.local`); máy trạm quản trị cài CA nội bộ để trình duyệt
  không cảnh báo.
- Nội dung dashboard (panel theo nhóm thiết bị: biên/VPN, Headend/CA,
  uplink, Khánh Hòa; báo cáo tháng PDF) dựng ở GĐ2 sau khi có dữ liệu thật,
  xuất cấu hình dashboard vào git để dựng lại được.

## Các lớp đăng nhập

1. **VPN có xác thực 2 yếu tố** — bắt buộc khi truy cập từ xa; đây là lớp
   2FA chính của hệ thống (đăng nhập dashboard bằng tài khoản nội bộ không
   có TOTP gốc, xem mục câu hỏi còn mở).
2. **Allowlist IP tại nginx/FortiGate** — ngoài vùng quản trị/VPN thì không
   tới được trang đăng nhập.
3. **Tài khoản dashboard riêng từng người** — không tài khoản dùng chung
   (bài học sự cố tài khoản VANHANH tại VTC Pay đã ghi trong thiết kế).
4. **SSH vào host log-hn-01** — chỉ người phụ trách phòng KTCN, đăng nhập
   bằng khóa, tắt root và tắt đăng nhập mật khẩu, chỉ từ vùng quản trị/VPN.
5. **Tài khoản dịch vụ nội bộ** (`admin` indexer, `wazuh-wui` API,
   `kibanaserver` dashboard) — chỉ dùng giữa các container, mật khẩu trong
   `.env` ngoài git, đổi khỏi mặc định ngay lần dựng đầu, không dùng để
   đăng nhập giao diện hằng ngày.

## Ma trận vai trò

| Quyền | Người xem | Điều tra | Quản trị hệ thống log |
|---|---|---|---|
| Xem dashboard, cảnh báo | Có | Có | Có |
| Tìm kiếm chỉ mục alerts (90 ngày) | Có | Có | Có |
| Tìm kiếm chỉ mục archives (14–30 ngày) | Không | Có | Có |
| Xuất log phục vụ điều tra (có audit, cần duyệt) | Không | Đề nghị + thực hiện sau duyệt | Duyệt theo ủy quyền lãnh đạo phòng |
| Xem trạng thái agent/nguồn log | Có | Có | Có |
| Sửa luật cảnh báo, decoder, dashboard | Không | Không | Có (qua git, có review) |
| Quản lý tài khoản dashboard | Không | Không | Có |
| SSH host, sửa cấu hình Compose | Không | Không | Có |
| Xóa/sửa log gốc `/raw` | Không | Không | **Không** (file đã đóng `chattr +i`; chỉ job hết hạn trên host được xóa, có ghi nhật ký) |
| Giữ khóa ký toàn vẹn, duyệt xuất log | Không | Không | Không — **lãnh đạo phòng KTCN** giữ |

Nguyên tắc tách quyền: người quản trị hệ thống log không trùng người quản
trị FortiGate, NMX, CA. Phân người cụ thể cho từng vai là câu hỏi còn mở
trong thiết kế, chốt trước nghiệm thu.

Ánh xạ khi cấu hình thật (GĐ1): tạo role trong Wazuh indexer/dashboard
tương ứng ba vai trên, giới hạn quyền đọc theo index pattern
(`wazuh-alerts-*` cho Người xem; thêm `wazuh-archives-*` cho Điều tra/Quản
trị), tắt quyền ghi/xóa index cho mọi vai người dùng, chỉ tài khoản dịch vụ
mới ghi được. Kiểm chứng bằng tài khoản thử của từng vai trước nghiệm thu
(tiêu chí: tài khoản quản trị không xóa được log gốc).

## Chính sách tài khoản

- Mật khẩu dashboard: tối thiểu 12 ký tự, đổi khi có người rời vị trí hoặc
  nghi lộ; khóa tài khoản sau số lần đăng nhập sai liên tiếp (ngưỡng đặt
  khi cấu hình, gợi ý 5 lần) và cảnh báo theo luật 1.
- Phiên đăng nhập tự hết hạn khi không hoạt động (gợi ý 30 phút).
- Cấp tài khoản: lãnh đạo phòng KTCN duyệt, ghi vào danh sách tài khoản
  (người, vai, ngày cấp). Thu hồi ngay khi chuyển việc; rà soát danh sách
  hằng tháng theo `docs/quy-trinh.md`.
- Tài khoản khẩn cấp (break-glass): một tài khoản quản trị dự phòng, mật
  khẩu niêm phong giữ ngoài máy log cùng khóa ký; dùng xong phải đổi mật
  khẩu và ghi biên bản.

## Nhật ký truy cập của chính hệ thống log

- Đăng nhập dashboard (thành công/thất bại), thay đổi luật, xuất log và
  đăng nhập SSH đều được thu ngược vào hệ thống như một nguồn log (nginx
  access log + audit của indexer/manager gửi về syslog-ng), cảnh báo theo
  cùng bộ luật. Người quản trị hệ thống log không sửa được nhật ký này vì
  nó nằm trong `/raw` đã khóa bất biến.
- Mỗi lần xuất log ghi audit: ai xuất, lúc nào, khoảng thời gian, băm gói
  xuất (script `scripts/export_logs.py` đã ghi audit JSONL).

## Đã chốt

- **GĐ1 dùng tài khoản nội bộ của dashboard** (chốt 19/12/2026), không nối
  AD/LDAP. Nối AD/LDAP hoặc SSO SAML/OIDC để phase sau nếu cần thu hồi tập
  trung; khi đó giữ tài khoản nội bộ quản trị làm đường dự phòng.

## Câu hỏi còn mở
- [ ] Có bắt 2FA ngay tại dashboard không, hay 2FA ở lớp VPN là đủ?
- [ ] Danh sách người cụ thể cho ba vai + người giữ khóa ký/break-glass.
- [ ] Dải IP VPN quản trị thật để điền allowlist nginx/FortiGate.
