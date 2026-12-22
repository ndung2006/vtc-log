#!/usr/bin/env python3
"""Poll SNMP ProView 7100: sysUpTime heartbeat + tham so quan trong.

Chay 5 phut/lan (cron/systemd timer tren may log). Community doc tu
bien moi truong SNMP_COMMUNITY, khong ghi vao repo/log. OID tham so
tan so/symbol rate/dich vu/dau ra can MIB Harmonic, khai qua bien
PROVIEW_OIDS (danh sach OID phan cach dau phay) khi co MIB; mac dinh
chi sysUpTime. Ket qua in dang dong log de syslog-ng thu, kem canh
bao khi gia tri doi so voi lan truoc (state file).
"""
import json, os, subprocess, sys

HOSTS = os.environ.get("PROVIEW_HOSTS",
                       "192.168.20.71,192.168.20.72,192.168.20.73,192.168.20.83").split(",")
COMMUNITY = os.environ.get("SNMP_COMMUNITY", "")
DEFAULT_OIDS = ["1.3.6.1.2.1.1.3.0"] + ['1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.5.289406980', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.6.289406980', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406977', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406978', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406979', '1.3.6.1.4.1.1563.4466.1.1.1.3.1.1.1.1.1.1.1.1.1.9.289406980']
OIDS = DEFAULT_OIDS + [o for o in
        os.environ.get("PROVIEW_OIDS", "").split(",") if o]
STATE = os.environ.get("PROVIEW_STATE", "/raw/proview-poll-state.json")


def snmpget(host, oid):
    out = subprocess.run(["snmpget", "-v2c", "-c", COMMUNITY, "-t", "3",
                          "-r", "1", "-Oqv", host, oid],
                         capture_output=True, text=True, timeout=15)
    return out.stdout.strip() if out.returncode == 0 else None


def main():
    if not COMMUNITY:
        print("PROVIEW_POLL loi: thieu SNMP_COMMUNITY", file=sys.stderr)
        return 2
    try:
        prev = json.load(open(STATE))
    except Exception:
        prev = {}
    cur = {}
    for host in HOSTS:
        for oid in OIDS:
            val = snmpget(host, oid)
            cur[f"{host}|{oid}"] = val
            if val is None:
                print(f"PROVIEW_POLL host={host} oid={oid} status=timeout")
            elif prev.get(f"{host}|{oid}") not in (None, val) \
                    and oid != "1.3.6.1.2.1.1.3.0":
                print(f"PROVIEW_POLL host={host} oid={oid} status=changed "
                      f"old={prev[f'{host}|{oid}']} new={val}")
            else:
                print(f"PROVIEW_POLL host={host} oid={oid} value={val}")
    try:
        json.dump(cur, open(STATE, "w"))
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
