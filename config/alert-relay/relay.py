#!/usr/bin/env python3
"""Gửi cảnh báo Telegram cho nhóm KTCN — SKELETON.

Nguyên tắc: tin Telegram chỉ gồm tên luật, mức, tên thiết bị, thời gian.
KHÔNG gửi log gốc, IP nội bộ hay tên tài khoản ra ngoài; chi tiết xem dashboard.

Cách nhận cảnh báo từ Wazuh manager (integratord script tùy biến gọi HTTP nội
bộ, hoặc đọc alerts.json dùng chung) chốt ở GĐ1. Khung này có sẵn hàm
send_telegram() và vòng lặp giữ container sống để kiểm tra cấu hình.
Token bot lấy từ biến môi trường (Docker secrets/.env ngoài git).
"""
import json
import os
import time
import urllib.request

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")


def format_alert(rule_name, level, device, when):
    return f"[{level}] {rule_name}\nThiet bi: {device}\nThoi gian: {when}"


def send_telegram(text):
    if not BOT_TOKEN or BOT_TOKEN == "REPLACE" or not CHAT_ID:
        print(f"[relay] chua cau hinh bot, bo qua: {text!r}", flush=True)
        return False
    payload = json.dumps({"chat_id": CHAT_ID, "text": text}).encode()
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status == 200


def main():
    print("[relay] khoi dong; cho co che nhan canh bao tu manager (chot GĐ1)",
          flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
