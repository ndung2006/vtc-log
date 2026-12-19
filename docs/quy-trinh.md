# Quy trình vận hành — hệ thống log tập trung VTC Digital

Ngắn gọn, thực dụng. Chi tiết kiến trúc ở `README.md`. Mọi thao tác trên log gốc
đều ghi nhật ký; quản trị hệ thống log không có quyền xóa log gốc.

## 1. Kiểm tra toàn vẹn

- Hằng ngày 00:05: đóng file raw ngày trước (nén `.gz` nếu áp dụng), container
  `integrity` chạy `scripts/pack_agent_archives.py` (đóng gói archives agent)
  rồi `scripts/manifest.py create` cho ngày đó.
- Hash neo (anchor) của manifest gửi ra ngoài hệ thống ngay trong ngày: email
  lãnh đạo phòng KTCN + ghi lên NAS. Đây là mốc đối chiếu chống sửa ngược.
- File raw đã đóng đặt `chattr +i` từng file trên host. Chỉ job xóa theo chính
  sách hết hạn mới gỡ `+i` và xóa, mỗi lần xóa ghi nhật ký.
- Hằng tuần: chạy `scripts/manifest.py verify` cho 7 ngày gần nhất, đối chiếu
  anchor với bản đã gửi ra ngoài. Hằng tháng: verify toàn bộ tháng, ký số
  manifest tháng bằng khóa offline do lãnh đạo phòng KTCN giữ (minisign/GPG),
  lưu chữ ký cùng manifest trên NAS và ngoài site.
- Nếu verify FAIL: coi như sự cố an ninh, giữ nguyên hiện trạng, báo lãnh đạo
  phòng, đối chiếu bản sao lưu restic và anchor đã gửi ra ngoài để xác định
  file/ngày bị sửa. Không tự sửa manifest cho khớp.

## 2. Xuất log phục vụ điều tra

- Chỉ xuất khi có yêu cầu và được lãnh đạo phòng KTCN duyệt; người xuất dùng
  tài khoản riêng vai Điều tra.
- Tìm nhanh trên dashboard (alerts 90 ngày, archives 14–30 ngày). Cần bằng
  chứng gốc hoặc ngoài khoảng chỉ mục: dùng `scripts/export_logs.py` tìm trong
  `/raw` theo IP/từ khóa + khoảng ngày.
- Gói xuất kèm SHA-256; audit record (ai xuất, lúc nào, khoảng thời gian,
  từ khóa, hash gói) ghi vào `export-audit.jsonl` và thu về hệ thống log.
- Bàn giao gói xuất kèm hash qua kênh nội bộ; người nhận kiểm tra hash trước
  khi dùng. Không gửi log gốc qua Telegram/email ngoài.

## 3. Khôi phục từ sao lưu (mục tiêu ≤ 4 giờ trên máy thử)

1. Chuẩn bị máy mới theo mục chuẩn bị host trong `README.md` (Ubuntu LTS,
   Docker, `vm.max_map_count`, mount `/data/raw` + `/data/index`, NTP, SSH key).
2. Kéo repo cấu hình từ git nội bộ, khôi phục `.env` và chứng chỉ từ nơi lưu
   bí mật (không nằm trong git).
3. Khôi phục dữ liệu bằng restic từ NAS (repo append-only): `/data/raw`,
   `/data/manifest`, cấu hình. Bản ngoài site ở Khánh Hòa dùng khi mất cả NAS.
4. `docker compose up -d`; kiểm tra container healthy, dashboard đăng nhập
   được, gửi log thử từ FortiGate thấy trên dashboard ≤ 60 giây.
5. Chỉ mục indexer: khôi phục snapshot nếu có, hoặc dựng lại từ log gốc/
   archives (chậm hơn nhưng không mất dữ liệu). Chạy verify manifest cho
   ngày gần nhất trước khi tuyên bố khôi phục xong.
6. Diễn tập khôi phục trên máy thử ít nhất 2 lần/năm, ghi thời gian thực tế.

Sao lưu: restic chạy hằng ngày từ container `backup` lên NAS qua rest-server
chế độ append-only (máy log bị chiếm cũng không xóa được bản sao lưu), cộng
một bản ngoài site tại Khánh Hòa. Chính sách giữ bằng thời hạn log gốc.
Kiểm tra `restic check` hằng tháng.

## Vận hành thường xuyên

Hằng ngày:
- Xem cảnh báo Telegram/email, xử lý mức Khẩn theo quy trình ứng phó sự cố
  (cân nhắc nghĩa vụ báo cáo 24h/72h).
- Kiểm tra anchor manifest đã gửi ra ngoài; nguồn nào im lặng bất thường.

Hằng tuần:
- Verify manifest 7 ngày; rà nguồn `unknown` trong raw để bổ sung inventory.
- Xem dung lượng `/data/raw`, `/data/index` (cảnh báo >80%, xử lý trước 90%).
- Rà tài khoản đăng nhập dashboard, tài khoản dùng chung còn sót.

Hằng tháng:
- Báo cáo tháng (độ phủ nguồn, cảnh báo theo luật, nguồn im lặng, dung lượng)
  làm bằng chứng hồ sơ cấp độ 3.
- Ký số manifest tháng offline; `restic check`; vá host; rà luật cảnh báo
  báo giả và tinh chỉnh ngưỡng.
- Nâng cấp phiên bản image (nếu có): kiểm chứng tag/digest mới trên máy thử,
  cập nhật `.env` + compose qua git, deploy trong cửa sổ bảo trì, không
  auto-update.
