#!/usr/bin/env python3
"""Merge cấu hình VTC-LOG vào ossec.conf mặc định của Wazuh manager.

Chạy trong container init-manager-config (image wazuh-manager) trước
khi manager khởi động, trên file ossec.conf trong named volume etc.
Idempotent: chạy lại nhiều lần cho cùng kết quả, không nhân đôi khối.

Cách merge (không chép nguyên fragment thành khối trùng lặp):
- <global>: đặt logall_json=yes, logall=no, jsonout_output=yes,
  alerts_log=yes ngay trong khối global sẵn có (thêm thẻ nếu thiếu).
- <alerts>: đặt log_alert_level=3.
- <remote> syslog TCP 15140 nhận bản envelope từ syslog-ng: thêm nếu
  chưa có cổng 15140, giữ nguyên <remote> secure 1514 và <auth> 1515
  mặc định của image.
- <integration> custom-telegram: thêm nếu chưa có.
- Đánh dấu bằng comment VTC-LOG để nhận biết phần đã merge.

Dùng: merge-ossec.py <ossec.conf>
"""
import re
import sys

MARKER = "<!-- VTC-LOG merged by config/coolify/merge-ossec.py -->"

SYSLOG_REMOTE = """  <remote>
    <connection>syslog</connection>
    <port>15140</port>
    <protocol>tcp</protocol>
    <allowed-ips>172.16.0.0/12</allowed-ips>
    <allowed-ips>10.0.0.0/8</allowed-ips>
  </remote>
"""

INTEGRATION = """  <integration>
    <name>custom-telegram</name>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
"""

GLOBAL_SETTINGS = {
    "logall_json": "yes",
    "logall": "no",
    "jsonout_output": "yes",
    "alerts_log": "yes",
}


def set_tag(block, tag, value):
    """Đặt <tag>value</tag> trong block; thay nếu có, thêm trước thẻ đóng nếu chưa."""
    pattern = re.compile(r"<%s>.*?</%s>" % (tag, tag), re.DOTALL)
    replacement = "<%s>%s</%s>" % (tag, value, tag)
    if pattern.search(block):
        return pattern.sub(replacement, block, count=1)
    close = block.rfind("</")
    return block[:close] + "    " + replacement + "\n  " + block[close:]


def merge_section(text, section, settings):
    """Áp settings vào khối <section> đầu tiên; tạo khối nếu chưa có."""
    pattern = re.compile(r"<%s>.*?</%s>" % (section, section), re.DOTALL)
    match = pattern.search(text)
    if match:
        block = match.group(0)
        for tag, value in settings.items():
            block = set_tag(block, tag, value)
        return text[:match.start()] + block + text[match.end():]
    inner = "".join("    <%s>%s</%s>\n" % (t, v, t)
                    for t, v in settings.items())
    block = "  <%s>\n%s  </%s>\n" % (section, inner, section)
    return insert_before_close(text, block)


def insert_before_close(text, block):
    idx = text.rfind("</ossec_config>")
    if idx == -1:
        raise ValueError("khong tim thay </ossec_config> trong ossec.conf")
    return text[:idx] + block + text[idx:]


def merge(text):
    if "</ossec_config>" not in text:
        raise ValueError("khong tim thay </ossec_config> trong ossec.conf")
    text = merge_section(text, "global", GLOBAL_SETTINGS)
    text = merge_section(text, "alerts", {"log_alert_level": "3"})
    # Khoi remote syslog 15140: them moi neu chua co, thay nguyen khoi
    # neu da co de allowed-ips luon khop ban hien tai (mang Docker
    # Coolify la 10.0.6.0/24, chi 172.16.0.0/12 thi manager dong ket
    # noi syslog-ng, vấp 20/12/2026). Cong 15140 khong publish ra host,
    # chi mang noi bo compose nen allowed-ips dai private la du.
    remote_pattern = re.compile(
        r"  <remote>\n    <connection>syslog</connection>.*?</remote>\n",
        re.DOTALL)
    if remote_pattern.search(text):
        text = remote_pattern.sub(SYSLOG_REMOTE, text, count=1)
    elif "<port>15140</port>" not in text:
        text = insert_before_close(text, SYSLOG_REMOTE)
    if "<name>custom-telegram</name>" not in text:
        text = insert_before_close(text, INTEGRATION)
    if MARKER not in text:
        text = text.replace("</ossec_config>", MARKER + "\n</ossec_config>", 1)
    return text


def main(argv):
    if len(argv) != 2:
        print("dung: merge-ossec.py <ossec.conf>", file=sys.stderr)
        return 2
    path = argv[1]
    with open(path, encoding="utf-8") as fh:
        original = fh.read()
    merged = merge(original)
    if merged != original:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(merged)
        print("[merge-ossec] da merge cau hinh VTC-LOG vao %s" % path)
    else:
        print("[merge-ossec] %s da co cau hinh VTC-LOG, khong doi" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
