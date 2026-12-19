#!/usr/bin/env python3
"""Sinh log giả lập cho hệ thống log tập trung VTC Digital (offline).

Mẫu log là GIẢ LẬP theo định dạng phổ biến của từng loại thiết bị, dùng để
test khung repo trước GĐ0. Mẫu thật phải thu ở GĐ0 để viết decoder chính thức.

Dùng:
  python3 simulate_logs.py --out /tmp/raw-test          # ghi file raw + envelope
  python3 simulate_logs.py --send udp://10.0.9.99:514   # gửi tới collector thật
  python3 simulate_logs.py --send tcp://10.0.9.99:514
"""
import argparse
import os
import socket
import sys
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=7))  # Asia/Ho_Chi_Minh


def envelope(event):
    """Bản chuyển tiếp sang Wazuh: envelope VTC1 + log gốc (khớp syslog-ng.conf)."""
    return (
        f"VTC1 device_id={event['device_id']} source_ip={event['source_ip']} "
        f"received_at={event['received_at'].isoformat()} | {event['raw']}"
    )


def _ev(device_id, source_ip, received_at, raw):
    return {
        "device_id": device_id,
        "source_ip": source_ip,
        "received_at": received_at,
        "raw": raw,
    }


def generate_events(base=None):
    """Danh sách sự kiện giả lập, xác định (deterministic) quanh thời điểm base."""
    base = base or datetime(2026, 12, 19, 21, 0, 0, tzinfo=TZ)
    events = []

    def at(minutes, seconds=0):
        return base + timedelta(minutes=minutes, seconds=seconds)

    def fg(ts, logdesc, action, status, user, srcip, extra=""):
        return _ev(
            "fortigate-100d", "10.0.2.1", ts,
            f'date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="FG100D" '
            f'devid="FGT100D000000001" logid="0100032001" type="event" '
            f'subtype="system" level="alert" vd="root" logdesc="{logdesc}" '
            f'action="{action}" status="{status}" user="{user}" srcip={srcip} '
            f'interface="mgmt"{extra}',
        )

    # FortiGate: đăng nhập sai, đăng nhập thành công, đổi luật tường lửa.
    events.append(fg(at(1), "Admin login failed", "login", "failed",
                     "admin", "10.0.9.50"))
    events.append(fg(at(2), "Admin login successful", "login", "success",
                     "nguyen.a", "10.0.9.50"))
    events.append(fg(at(3), "Firewall policy edited", "edit", "success",
                     "nguyen.a", "10.0.9.50",
                     ' policyid=42 policyname="allow-mgmt"'))

    # OpenVPN: 5 lần đăng nhập sai trong 5 phút (kích hoạt luật 1)
    # + 1 lần thành công từ IP lạ/nước ngoài giả lập (luật 3).
    for i in range(5):
        ts = at(5 + i)
        events.append(_ev(
            "openvpn", "10.0.2.2", ts,
            f"{ts:%b %d %H:%M:%S} vpn-gw openvpn[1234]: 198.51.100.23:5123{i} "
            f"user 'tran.b' authentication_failed",
        ))
    ts = at(15)
    events.append(_ev(
        "openvpn", "10.0.2.2", ts,
        f"{ts:%b %d %H:%M:%S} vpn-gw openvpn[1234]: 203.0.113.77:51240 "
        f"user 'le.c' authentication_success",
    ))

    # Windows MSSQL (agent): đăng nhập sai + xóa log Event 1102 (luật 9).
    ts = at(20)
    events.append(_ev(
        "windows-mssql", "10.0.9.20", ts,
        f'{{"win":{{"system":{{"eventID":"4625","computer":"MSSQL01"}},'
        f'"eventdata":{{"targetUserName":"sa","ipAddress":"10.0.9.60"}}}}}}',
    ))
    ts = at(21)
    events.append(_ev(
        "windows-mssql", "10.0.9.20", ts,
        f'{{"win":{{"system":{{"eventID":"1102","computer":"MSSQL01"}}}}}}',
    ))

    # NMX (agent Windows Server 2012): đổi cấu hình Mux (luật 5).
    ts = at(25)
    events.append(_ev(
        "nmx", "10.0.5.10", ts,
        f'{{"win":{{"system":{{"eventID":"1000","computer":"NMX01",'
        f'"providerName":"NMX"}},"eventdata":{{"message":"StatMux '
        f'configuration changed by operator1"}}}}}}',
    ))

    # Thiết bị broadcast: Electra X2 + ProView 7100 syslog mẫu.
    ts = at(30)
    events.append(_ev(
        "headend", "10.0.5.12", ts,
        f"{ts:%b %d %H:%M:%S} electra-x2 encoder: user operator1 login success "
        f"from 10.0.9.70",
    ))
    ts = at(31)
    events.append(_ev(
        "headend", "10.0.5.13", ts,
        f"{ts:%b %d %H:%M:%S} proview-7100 ird: signal lock lost on input 1",
    ))

    # SNMP trap mẫu (đã qua snmptrapd handler, tiền tố SNMPTRAP).
    ts = at(35)
    events.append(_ev(
        "snmp-trap", "127.0.0.1", ts,
        "SNMPTRAP host=comtech-01 trap_source=10.0.7.11 "
        "SNMPv2-MIB::snmpTrapOID.0 = COMTECH-MIB::txPowerAlarm; "
        "COMTECH-MIB::txPower.0 = 42",
    ))
    return events


def write_raw(base_dir, events):
    """Ghi raw nguyên văn + bản envelope theo cấu trúc <năm>/<tháng>/<ngày>/."""
    written = []
    for event in events:
        ts = event["received_at"]
        day_dir = os.path.join(base_dir, f"{ts:%Y}", f"{ts:%m}", f"{ts:%d}")
        os.makedirs(day_dir, exist_ok=True)
        raw_path = os.path.join(day_dir, f"{event['device_id']}.log")
        with open(raw_path, "a", encoding="utf-8") as fh:
            fh.write(event["raw"] + "\n")
        env_path = os.path.join(day_dir, f"{event['device_id']}.envelope.log")
        with open(env_path, "a", encoding="utf-8") as fh:
            fh.write(envelope(event) + "\n")
        written.append(raw_path)
    return sorted(set(written))


def send_events(events, target):
    """Gửi log gốc qua UDP/TCP tới collector (khi đã có máy thật ở GĐ0/GĐ1)."""
    scheme, _, rest = target.partition("://")
    host, _, port = rest.partition(":")
    port = int(port or 514)
    if scheme == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for event in events:
            sock.sendto(event["raw"].encode(), (host, port))
    elif scheme == "tcp":
        with socket.create_connection((host, port), timeout=5) as sock:
            for event in events:
                sock.sendall((event["raw"] + "\n").encode())
    else:
        raise ValueError(f"Chỉ hỗ trợ udp:// hoặc tcp://, nhận được: {target}")
    return len(events)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="Thư mục raw để ghi file giả lập")
    parser.add_argument("--send", help="Gửi tới collector, vd udp://10.0.9.99:514")
    args = parser.parse_args(argv)
    events = generate_events()
    if args.out:
        for path in write_raw(args.out, events):
            print(f"da ghi {path}")
    if args.send:
        print(f"da gui {send_events(events, args.send)} su kien toi {args.send}")
    if not args.out and not args.send:
        for event in events:
            print(envelope(event))
    return 0


if __name__ == "__main__":
    sys.exit(main())
