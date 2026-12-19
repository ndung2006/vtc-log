#!/usr/bin/env python3
"""Alert-relay: nhận cảnh báo nội bộ, lọc nội dung, gửi Telegram nhóm KTCN.

Cơ chế nhận cảnh báo (chốt GĐ1): HTTP nội bộ trong mạng core.
- Wazuh manager: integratord gọi config/wazuh/integrations/custom-telegram.py,
  script đó POST JSON tới http://alert-relay:8080/alert.
- watchdog (luật 11/12) POST cùng endpoint.
Cổng 8080 không publish ra host, chỉ mạng core. Nếu đặt biến
RELAY_SHARED_SECRET, relay bắt header X-Relay-Token khớp (so sánh hằng
thời gian); phía gửi đọc cùng biến từ môi trường.

Nguyên tắc nội dung: tin Telegram CHỈ gồm tên luật, mức, tên thiết bị,
thời gian và trạng thái hồi phục. sanitize_alert() dùng whitelist trường
và loại mọi IP/tài khoản lọt vào chuỗi còn lại — log gốc, IP nội bộ, tên
tài khoản tuyệt đối không ra ngoài; chi tiết xem trên dashboard.

Mất mạng/Telegram lỗi: cảnh báo vào hàng đợi đĩa (RELAY_QUEUE_DIR), vòng
lặp nền gửi bù theo thứ tự cũ trước. Token bot + chat id từ biến môi
trường (Docker secrets/.env ngoài git), không ghi vào file.
"""
import hmac
import json
import os
import re
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
SHARED_SECRET = os.environ.get("RELAY_SHARED_SECRET", "")
QUEUE_DIR = os.environ.get("RELAY_QUEUE_DIR", "/queue")
LISTEN_PORT = int(os.environ.get("RELAY_PORT", "8080"))
MAX_BODY_BYTES = 64 * 1024

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_USER_RE = re.compile(
    r"(?i)\b(?:user(?:name)?|account|tai khoan|login)\s*[:=]\s*\S+")
_ALLOWED_LEVELS = {"Trung binh", "Cao", "Khan", "Khẩn"}


def level_name(level):
    """Chuẩn hóa mức: số Wazuh 0-15 hoặc chuỗi tiếng Việt -> 3 mức thiết kế."""
    if isinstance(level, (int, float)) or (isinstance(level, str) and level.isdigit()):
        value = int(level)
        if value >= 13:
            return "Khan"
        if value >= 8:
            return "Cao"
        return "Trung binh"
    text = str(level or "").strip()
    return text if text in _ALLOWED_LEVELS else "Trung binh"


def _scrub(text):
    """Loại IP và cặp user=... khỏi chuỗi; cắt độ dài tránh tin dài bất thường."""
    text = _USER_RE.sub("[da loai]", str(text or ""))
    text = _IPV4_RE.sub("[da loai]", text)
    text = _IPV6_RE.sub("[da loai]", text)
    return " ".join(text.split())[:200]


def sanitize_alert(alert):
    """Whitelist đúng 5 trường được phép ra Telegram; mọi trường khác bỏ."""
    if not isinstance(alert, dict):
        alert = {}
    rule_name = alert.get("rule_name") or alert.get("rule") or "Canh bao"
    if isinstance(rule_name, dict):
        rule_name = rule_name.get("description") or "Canh bao"
    device = alert.get("device") or alert.get("device_id") or "khong ro"
    if isinstance(device, dict):
        device = device.get("name") or "khong ro"
    status = alert.get("status") or "firing"
    return {
        "rule_name": _scrub(rule_name),
        "level": level_name(alert.get("level")),
        "device": _scrub(device),
        # Gio chi giu ky tu ISO, tranh regex IP an nham "12:00:00".
        "time": re.sub(r"[^0-9T:\-+./ ]", "",
                       str(alert.get("time") or alert.get("timestamp") or ""))[:40],
        "status": "recovered" if status == "recovered" else "firing",
    }


def format_message(clean):
    header = "[HOI PHUC]" if clean["status"] == "recovered" else f"[{clean['level']}]"
    return (f"{header} {clean['rule_name']}\n"
            f"Thiet bi: {clean['device']}\n"
            f"Thoi gian: {clean['time']}")


def send_telegram(text, token=None, chat_id=None, opener=None):
    token = BOT_TOKEN if token is None else token
    chat_id = CHAT_ID if chat_id is None else chat_id
    if not token or token == "REPLACE" or not chat_id or chat_id == "REPLACE":
        print(f"[relay] chua cau hinh bot, bo qua: {text!r}", flush=True)
        return False
    payload = json.dumps({"chat_id": chat_id, "text": text}).encode()
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=10) as response:
        return response.status == 200


class DiskQueue:
    """Hàng đợi đĩa: mỗi cảnh báo đã lọc là một file JSON, gửi bù khi có mạng."""

    def __init__(self, queue_dir):
        self.queue_dir = queue_dir

    def enqueue(self, clean):
        os.makedirs(self.queue_dir, exist_ok=True)
        name = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}.json"
        tmp = os.path.join(self.queue_dir, name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(clean, fh, ensure_ascii=False)
        os.replace(tmp, os.path.join(self.queue_dir, name))
        return name

    def pending(self):
        if not os.path.isdir(self.queue_dir):
            return []
        return sorted(n for n in os.listdir(self.queue_dir)
                      if n.endswith(".json"))

    def flush(self, send_fn):
        """Gửi theo thứ tự cũ trước; dừng ở lỗi đầu tiên để giữ thứ tự."""
        sent = 0
        for name in self.pending():
            path = os.path.join(self.queue_dir, name)
            with open(path, encoding="utf-8") as fh:
                clean = json.load(fh)
            try:
                ok = send_fn(format_message(clean))
            except Exception as exc:  # mất mạng: giữ hàng đợi, thử lại sau
                print(f"[relay] gui that bai, giu hang doi: {exc}", flush=True)
                break
            if not ok:
                break
            os.remove(path)
            sent += 1
        return sent


def handle_alert(alert, queue, send_fn=None):
    """Lọc -> thử gửi ngay -> lỗi thì vào hàng đợi. Trả 'sent' hoặc 'queued'."""
    clean = sanitize_alert(alert)
    send_fn = send_fn or send_telegram
    try:
        if send_fn(format_message(clean)):
            return "sent"
    except Exception as exc:
        print(f"[relay] gui that bai, vao hang doi: {exc}", flush=True)
    queue.enqueue(clean)
    return "queued"


def make_handler(queue, send_fn=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/healthz":
                self._reply(200, {"status": "ok", "queued": len(queue.pending())})
            else:
                self._reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/alert":
                return self._reply(404, {"error": "not found"})
            if SHARED_SECRET:
                given = self.headers.get("X-Relay-Token", "")
                if not hmac.compare_digest(given, SHARED_SECRET):
                    return self._reply(403, {"error": "forbidden"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                return self._reply(400, {"error": "bad length"})
            try:
                alert = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                return self._reply(400, {"error": "bad json"})
            result = handle_alert(alert, queue, send_fn)
            self._reply(202, {"result": result})

        def _reply(self, code, payload):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main():
    queue = DiskQueue(QUEUE_DIR)
    server = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), make_handler(queue))

    def flusher():
        while True:
            time.sleep(60)
            if queue.pending():
                queue.flush(send_telegram)

    threading.Thread(target=flusher, daemon=True).start()
    print(f"[relay] nghe POST /alert cong {LISTEN_PORT} (mang core), "
          f"hang doi {QUEUE_DIR}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
