#!/usr/bin/env python3
"""Poll SNMP ProView 7100: sysUpTime heartbeat + tham so quan trong.

Chay 5 phut/lan (cron/systemd timer tren may log). Community doc tu
bien moi truong SNMP_COMMUNITY, khong ghi vao repo/log. OID tham so
tan so/symbol rate/dich vu/dau ra can MIB Harmonic, khai qua bien
PROVIEW_OIDS (danh sach OID phan cach dau phay) khi co MIB; mac dinh
chi sysUpTime. Ket qua in dang dong log.

Canh bao chuyen trang thai (ok->timeout, timeout->ok, tham so doi)
POST sang alert-relay khi co --relay-url (hoac env PROVIEW_RELAY_URL);
relay chua co bot Telegram thi xep hang dia, gui bu sau. Chi bao khi
chuyen trang thai, khong spam moi chu ky 5 phut.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

HOSTS = os.environ.get("PROVIEW_HOSTS",
                       "192.168.20.71,192.168.20.72,192.168.20.73,192.168.20.83").split(",")
COMMUNITY = os.environ.get("SNMP_COMMUNITY", "")
SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"
DEFAULT_OIDS = [SYS_UPTIME_OID] + ['1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406980', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406980', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406980']
OIDS = DEFAULT_OIDS + [o for o in
                           os.environ.get("PROVIEW_OIDS", "").split(",") if o]
STATE = os.environ.get("PROVIEW_STATE", "/raw/proview-poll-state.json")
RULE_POLL = (100013, "ProView poll SNMP")


def snmpget(host, oid):
    out = subprocess.run(["snmpget", "-v2c", "-c", COMMUNITY, "-t", "3",
                          "-r", "1", "-Oqv", host, oid],
                         capture_output=True, text=True, timeout=15)
    return out.stdout.strip() if out.returncode == 0 else None


def _alert(level, host, status, now, detail):
    return {
        "rule_id": RULE_POLL[0],
        "rule_name": RULE_POLL[1],
        "level": level,
        "device_id": "proview-7100",
        # Relay loc IP day du khoi tin Telegram; chi ghi octet cuoi.
        "device": f"ProView 7100 host .{host.rsplit('.', 1)[-1]}",
        "status": status,
        "time": now.isoformat(),
        "detail": detail,
    }


def run_poll(hosts, oids, getter, prev, now=None):
    """Mot chu ky poll. Tra (lines, cur_state, alerts).

    Trang thai song/chet cua host xac dinh theo sysUpTime; luu trong
    state duoi khoa __status__|<host> de chi bao khi chuyen trang thai.
    State cu (chi co gia tri OID) van doc duoc: thieu __status__ coi
    nhu ok, nen lan timeout dau tien sau nang cap van bao.
    """
    now = now or datetime.now(timezone.utc)
    lines, alerts, cur = [], [], {}
    for host in hosts:
        host_ok = None
        for oid in oids:
            val = getter(host, oid)
            cur[f"{host}|{oid}"] = val
            if oid == SYS_UPTIME_OID:
                host_ok = val is not None
            if val is None:
                lines.append(
                    f"PROVIEW_POLL host={host} oid={oid} status=timeout")
            elif prev.get(f"{host}|{oid}") not in (None, val) \
                    and oid != SYS_UPTIME_OID:
                lines.append(
                    f"PROVIEW_POLL host={host} oid={oid} status=changed "
                    f"old={prev[f'{host}|{oid}']} new={val}")
                alerts.append(_alert(
                    "Trung binh", host, "firing", now,
                    {"oid": oid, "old": prev[f"{host}|{oid}"], "new": val}))
            else:
                lines.append(f"PROVIEW_POLL host={host} oid={oid} value={val}")
        was = prev.get(f"__status__|{host}", "ok")
        current = "ok" if host_ok else "timeout"
        cur[f"__status__|{host}"] = current
        if current == "timeout" and was != "timeout":
            alerts.append(_alert("Cao", host, "firing", now,
                                 {"reason": "sysUpTime timeout"}))
        elif current == "ok" and was == "timeout":
            alerts.append(_alert("Trung binh", host, "recovered", now,
                                 {"reason": "sysUpTime tro lai"}))
    return lines, cur, alerts


def post_alerts(alerts, relay_url):
    hdr_value = os.environ.get("RELAY_SHARED_SECRET", "")
    sent = 0
    for alert in alerts:
        request = urllib.request.Request(
            relay_url,
            data=json.dumps(alert).encode(),
            headers={"Content-Type": "application/json",
                     **({"X-Relay-Token": hdr_value} if hdr_value else {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status in (200, 202):
                    sent += 1
        except Exception as exc:  # relay chet khong duoc lam hong poll
            print(f"PROVIEW_POLL loi gui relay: {exc}", file=sys.stderr)
    return sent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--relay-url", default=os.environ.get("PROVIEW_RELAY_URL", ""),
        help="POST canh bao chuyen trang thai sang alert-relay, "
             "vd http://alert-relay:8080/alert")
    args = parser.parse_args(argv)
    if not COMMUNITY:
        print("PROVIEW_POLL loi: thieu SNMP_COMMUNITY", file=sys.stderr)
        return 2
    try:
        prev = json.load(open(STATE))
    except Exception:
        prev = {}
    lines, cur, alerts = run_poll(HOSTS, OIDS, snmpget, prev)
    for line in lines:
        print(line)
    try:
        json.dump(cur, open(STATE, "w"))
    except Exception:
        pass
    if args.relay_url and alerts:
        post_alerts(alerts, args.relay_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
