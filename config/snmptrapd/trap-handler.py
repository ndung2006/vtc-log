#!/usr/bin/env python3
"""Handler cho snmptrapd: đọc trap từ stdin, chuyển thành một dòng syslog
gửi UDP vào syslog-ng (cổng 514 nội bộ) với tiền tố SNMPTRAP.

Định dạng stdin của snmptrapd traphandle:
    <hostname>
    <IP nguồn>
    <OID> <giá trị>
    ...
SKELETON: kiểm chứng định dạng thật với thiết bị ở GĐ0/GĐ1.
"""
import os
import socket
import sys

SYSLOG_HOST = os.environ.get("SYSLOG_FORWARD_HOST", "syslog-ng")
SYSLOG_PORT = int(os.environ.get("SYSLOG_FORWARD_PORT", "514"))


def trap_to_syslog(lines):
    lines = [ln.rstrip("\n") for ln in lines if ln.strip()]
    if not lines:
        return None
    hostname = lines[0]
    source_ip = lines[1] if len(lines) > 1 else "unknown"
    varbinds = "; ".join(lines[2:])
    return f"SNMPTRAP host={hostname} trap_source={source_ip} {varbinds}"


def main():
    message = trap_to_syslog(sys.stdin.readlines())
    if not message:
        return 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(message.encode("utf-8", "replace"), (SYSLOG_HOST, SYSLOG_PORT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
