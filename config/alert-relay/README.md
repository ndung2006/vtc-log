# alert-relay — gửi cảnh báo Telegram

Container duy nhất được egress HTTPS tới `api.telegram.org` (chặn bằng luật
FortiGate theo FQDN). Mọi cảnh báo đi qua relay để lọc nội dung một chỗ.

## Cơ chế nhận cảnh báo (chốt GĐ1)

HTTP nội bộ trong mạng `core`, cổng 8080, **không publish ra host**:

- Wazuh manager: integratord gọi
  `config/wazuh/integrations/custom-telegram.py` (gắn vào
  `/var/ossec/integrations/`), script trích tên luật/mức/thiết bị/thời gian
  rồi `POST http://alert-relay:8080/alert`.
- watchdog luật 11/12 (`scripts/watchdog.py --relay-url
  http://alert-relay:8080/alert`) POST cùng endpoint.
- Nếu đặt `RELAY_SHARED_SECRET` trong `.env`, relay bắt header
  `X-Relay-Token` khớp; phía gửi đọc cùng biến. Manager container cần biến
  này trong environment (đã khai trong compose) — kiểm chứng integratord
  có truyền environment cho script con ở GĐ1, nếu không thì đặt bí mật
  trong file chỉ root đọc trên manager và sửa script đọc file đó.

## Lọc nội dung

Tin Telegram chỉ gồm tên luật, mức (Trung binh/Cao/Khan), tên thiết bị,
thời gian, trạng thái hồi phục. `sanitize_alert()` dùng whitelist trường
và loại IP/tài khoản lọt vào chuỗi; log gốc/IP nội bộ/tên tài khoản không
bao giờ ra ngoài. Chi tiết xem trên dashboard qua VPN.

## Hàng đợi khi mất mạng

Gửi lỗi (mất mạng, Telegram lỗi, chưa cấu hình bot): cảnh báo đã lọc vào
hàng đợi đĩa `RELAY_QUEUE_DIR` (volume `relay-queue`), vòng lặp nền 60 giây
gửi bù theo thứ tự cũ trước. `GET /healthz` trả số cảnh báo đang chờ.

## Biến môi trường

`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `RELAY_SHARED_SECRET` (tùy chọn),
`RELAY_QUEUE_DIR` (mặc định `/queue`), `RELAY_PORT` (mặc định 8080).
Token/chat id điền trong `.env` ngoài git.
