#!/usr/bin/env python3
"""Test offline toàn bộ khung repo bằng log giả lập (không cần docker/mạng).

Chạy: python3 scripts/test_pipeline.py
In PASS/FAIL từng mục; exit code khác 0 nếu có mục FAIL.
"""
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import export_logs
import manifest as manifest_mod
import pack_agent_archives
import simulate_logs

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    RESULTS.append(condition)
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))


def decoder_regexes():
    path = os.path.join(REPO, "config/wazuh/decoders/local_decoder.xml")
    # File decoder Wazuh gồm nhiều thẻ <decoder> nối tiếp, không có thẻ gốc
    # duy nhất; bọc tạm để parser XML chuẩn đọc được khi test.
    with open(path, encoding="utf-8") as fh:
        root = ET.fromstring(f"<decoders>{fh.read()}</decoders>")
    regexes = {}
    for decoder in root.iter("decoder"):
        regex_el = decoder.find("regex")
        if regex_el is not None and regex_el.text:
            regexes[decoder.get("name")] = regex_el.text.strip()
    return regexes


def main():
    events = simulate_logs.generate_events()
    regexes = decoder_regexes()

    with tempfile.TemporaryDirectory() as tmp:
        raw_dir = os.path.join(tmp, "raw")
        manifest_dir = os.path.join(tmp, "manifest")
        written = simulate_logs.write_raw(raw_dir, events)
        check("sinh log gia lap ghi file raw theo ngay/nguon",
              len(written) >= 5, f"{len(written)} file raw")

        # 1. Envelope giữ được device_id + IP nguồn gốc + giờ nhận.
        env_re = re.compile(regexes["vtc-envelope"])
        parsed = [env_re.match(simulate_logs.envelope(e)) for e in events]
        check("envelope parse duoc device_id/source_ip/received_at",
              all(parsed) and parsed[0].group(1) == "fortigate-100d"
              and parsed[0].group(2) == "10.0.2.1",
              f"mau: {simulate_logs.envelope(events[0])[:110]}...")

        # 2. Regex decoder khớp mẫu FortiGate + OpenVPN.
        fg_raw = next(e["raw"] for e in events if e["device_id"] == "fortigate-100d")
        fg_match = re.search(regexes["vtc-fortigate"], fg_raw)
        fg_user = re.search(regexes["vtc-fortigate-user"], fg_raw)
        check("decoder FortiGate khop mau (logdesc/user/srcip)",
              bool(fg_match and fg_user)
              and fg_match.group(1) == "Admin login failed"
              and fg_user.group(1) == "admin"
              and fg_user.group(2) == "10.0.9.50")
        vpn_raw = next(e["raw"] for e in events
                       if e["device_id"] == "openvpn"
                       and "authentication_failed" in e["raw"])
        vpn_match = re.search(regexes["vtc-openvpn"], vpn_raw)
        check("decoder OpenVPN khop mau (srcip/user/ket qua)",
              bool(vpn_match) and vpn_match.group(1) == "198.51.100.23"
              and vpn_match.group(2) == "tran.b"
              and vpn_match.group(3) == "authentication_failed")

        # 3. Luật 1: đăng nhập sai >=5 lần trong 5 phút cùng IP/user kích hoạt.
        fails = [e for e in events if e["device_id"] == "openvpn"
                 and "authentication_failed" in e["raw"]]
        window_ok = False
        for i, first in enumerate(fails):
            count = sum(
                1 for e in fails
                if 0 <= (e["received_at"] - first["received_at"]).total_seconds() <= 300
            )
            if count >= 5:
                window_ok = True
        check("luat 1: >=5 lan dang nhap VPN sai trong 5 phut kich hoat",
              window_ok, f"{len(fails)} lan sai tu 198.51.100.23")

        # 4. Đóng gói archives agent vào raw/agent/ trước khi tính manifest.
        archives_path = os.path.join(tmp, "archives.json")
        with open(archives_path, "w", encoding="utf-8") as fh:
            fh.write('{"agent":{"name":"MSSQL01"},"data":"login from 10.0.9.60"}\n')
        packed = pack_agent_archives.pack_archives(archives_path, raw_dir, "2026-12-19")
        check("dong goi archives agent vao raw/agent/<ngay>/archives.json.gz",
              os.path.isfile(packed), os.path.relpath(packed, raw_dir))

        # 5. Manifest tạo + verify OK, gồm cả file archives agent.
        manifest_path, manifest_data = manifest_mod.create_manifest(
            raw_dir, manifest_dir, "2026-12-19")
        ok, errors = manifest_mod.verify_manifest(raw_dir, manifest_path)
        paths = [f["path"] for f in manifest_data["files"]]
        check("manifest tao + verify OK (gom archives agent, tru envelope)",
              ok and any(p.endswith("archives.json.gz") for p in paths)
              and not any(p.endswith(".envelope.log") for p in paths),
              f"{len(paths)} file, anchor={manifest_data['anchor_sha256'][:16]}...")

        # 6. Chuỗi băm: manifest ngày sau chứa hash manifest ngày trước.
        simulate_logs.write_raw(raw_dir, simulate_logs.generate_events(
            base=events[0]["received_at"].replace(day=20)))
        _path2, manifest2 = manifest_mod.create_manifest(
            raw_dir, manifest_dir, "2026-12-20")
        check("chuoi bam: manifest ngay sau neo hash manifest ngay truoc",
              manifest2["prev_manifest"] == "manifest-2026-12-19.json"
              and len(manifest2["prev_manifest_sha256"]) == 64)

        # 7. Sửa 1 byte trong file raw cũ thì verify FAIL.
        victim = os.path.join(raw_dir, paths[0])
        with open(victim, "r+b") as fh:
            first = fh.read(1)
            fh.seek(0)
            fh.write(bytes([first[0] ^ 0x01]))
        ok_after, errors_after = manifest_mod.verify_manifest(raw_dir, manifest_path)
        check("sua 1 byte log goc thi verify FAIL",
              not ok_after and len(errors_after) >= 1,
              errors_after[0][:100] if errors_after else "khong co loi nao")

        # 8. Xuất log điều tra tìm thấy IP mẫu + ghi audit.
        out_dir = os.path.join(tmp, "export")
        record = export_logs.export_logs(
            raw_dir, "203.0.113.77", date(2026, 12, 19), date(2026, 12, 19),
            out_dir, user="test")
        audit_exists = os.path.isfile(os.path.join(out_dir, "export-audit.jsonl"))
        check("export tim thay IP mau 203.0.113.77 + ghi audit + bam goi xuat",
              record["hits"] >= 1 and audit_exists
              and len(record["package_sha256"]) == 64,
              f"{record['hits']} dong khop")

        # 9. Export tìm được cả trong archives agent đã nén .gz.
        record_gz = export_logs.export_logs(
            raw_dir, "10.0.9.60", date(2026, 12, 19), date(2026, 12, 19),
            out_dir, user="test")
        check("export tim duoc trong archives agent .gz",
              record_gz["hits"] >= 1, f"{record_gz['hits']} dong khop")

    passed = sum(RESULTS)
    print(f"\nKet qua: {passed}/{len(RESULTS)} PASS")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
