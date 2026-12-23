#!/usr/bin/env python3
"""Test offline toàn bộ khung repo bằng log giả lập (không cần docker/mạng).

Chạy: python3 scripts/test_pipeline.py
In PASS/FAIL từng mục; exit code khác 0 nếu có mục FAIL.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import export_logs
import manifest as manifest_mod
import measure_eps
import pack_agent_archives
import simulate_logs
import watchdog


def load_module(name, rel_path):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(REPO, rel_path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    RESULTS.append(condition)
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))


def decoder_elements():
    path = os.path.join(REPO, "config/wazuh/decoders/local_decoder.xml")
    # File decoder Wazuh gồm nhiều thẻ <decoder> nối tiếp, không có thẻ gốc
    # duy nhất; bọc tạm để parser XML chuẩn đọc được khi test.
    with open(path, encoding="utf-8") as fh:
        root = ET.fromstring(f"<decoders>{fh.read()}</decoders>")
    return list(root.iter("decoder"))


def decoder_regexes():
    regexes = {}
    for decoder in decoder_elements():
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

        # 2. Cấu trúc decoder hợp lệ theo luật một cấp của Wazuh 4.14:
        # decoder con không làm cha được (analysisd lỗi 2101 nếu lồng cấp),
        # mọi <parent> phải trỏ tới decoder không có parent, và decoder con
        # phải use_own_name để rules decoded_as khớp tên riêng.
        decoders = decoder_elements()
        parents = {}
        own_name = {}
        for decoder in decoders:
            parent_el = decoder.find("parent")
            parents[decoder.get("name")] = (
                parent_el.text.strip()
                if parent_el is not None and parent_el.text else None)
            own_el = decoder.find("use_own_name")
            own_name[decoder.get("name")] = (
                own_el is not None and (own_el.text or "").strip() == "true")
        # Sibling decoder cung ten cha (fortigate-firewall-v5/v6 cua Wazuh)
        # duoc phep tu tro parent vao chinh ten do de boc envelope.
        structure_ok = all(
            (parent in parents and parents[parent] is None)
            or parent == name
            for name, parent in parents.items() if parent is not None)
        own_name_ok = all(
            own_name[name] for name, parent in parents.items()
            if parent is not None and name.startswith("vtc-"))
        check("decoder mot cap: parent khong co parent, con use_own_name",
              structure_ok and own_name_ok
              and parents.get("vtc-fortigate") == "vtc-envelope"
              and parents.get("vtc-openvpn") == "vtc-envelope"
              and parents.get("vtc-headend") == "vtc-envelope",
              f"parents={parents}")

        # 2b. Mọi prematch/regex decoder + field trong rules phải khai
        # type="pcre2": cú pháp ở đây là PCRE ([^"]+, \[, \|, ^(a|b)$),
        # mặc định osregex của Wazuh không hỗ trợ (+/* chỉ sau biểu thức
        # gạch chéo, không ?, không alternation trong nhóm, không lớp
        # ký tự []) nên analysisd chết lỗi 1452 khi thiếu type.
        expr_tags = [el for d in decoders for el in d
                     if el.tag in ("prematch", "regex")]
        rules_path = os.path.join(REPO, "config/wazuh/rules/local_rules.xml")
        with open(rules_path, encoding="utf-8") as fh:
            rules_root = ET.fromstring(fh.read())
        field_tags = list(rules_root.iter("field"))
        check("decoder/rules: moi prematch/regex/field type=pcre2",
              len(expr_tags) == 14
              and all(el.get("type") == "pcre2" for el in expr_tags)
              and len(field_tags) == 4
              and all(el.get("type") == "pcre2" for el in field_tags),
              f"{len(expr_tags)} the decoder, {len(field_tags)} the field")

        # 2c. Rules hợp lệ theo cú pháp Wazuh 4.14: <field> chỉ cho
        # trường động — trường tĩnh (srcuser/user/srcip/action/status/
        # id/url/...) dùng thẻ riêng, analysisd chết "Field 'srcuser'
        # is static" + CRITICAL (1220) nếu dùng <field name="srcuser">.
        # Tài khoản đăng nhập bóc vào "user" (alias dstuser) ở decoder
        # và luật 100005 so bằng <user type="pcre2">. Rà thêm: id duy
        # nhất dải local 100000+, level 0-16, if_sid/if_matched_sid
        # trỏ rule có thật, frequency đi cùng timeframe, decoded_as
        # trỏ decoder có thật, <match> sregex không chứa .* literal.
        static_fields = {"srcuser", "dstuser", "user", "srcip", "dstip",
                         "srcport", "dstport", "id", "url", "action",
                         "status", "system_name", "hostname",
                         "program_name", "protocol", "data",
                         "extra_data", "location"}
        rule_els = list(rules_root.iter("rule"))
        rule_ids = [int(r.get("id")) for r in rule_els]
        refs_ok = True
        for r in rule_els:
            for tag in ("if_sid", "if_matched_sid"):
                el = r.find(tag)
                if el is not None and el.text:
                    refs_ok = refs_ok and all(
                        int(x) in rule_ids
                        for x in el.text.replace(",", " ").split())
            if r.get("frequency"):
                refs_ok = refs_ok and bool(r.get("timeframe")) \
                    and r.find("if_matched_sid") is not None
        user_tags = list(rules_root.iter("user"))
        decoder_orders = " ".join(
            (d.findtext("order") or "") for d in decoders)
        rules_ok = (
            not any(el.get("name") in static_fields
                    for el in field_tags)
            and len(user_tags) == 1
            and user_tags[0].get("type") == "pcre2"
            and "user" in decoder_orders
            and "srcuser" not in decoder_orders
            and len(rule_ids) == len(set(rule_ids))
            and all(i >= 100000 for i in rule_ids)
            and all(0 <= int(r.get("level")) <= 16 for r in rule_els)
            and refs_ok
            and all((el.text or "").strip() in parents
                    for el in rules_root.iter("decoded_as"))
            and not any(".*" in (el.text or "")
                        for el in rules_root.iter("match"))
            and all(r.find("description") is not None
                    and r.find("group") is not None for r in rule_els))
        check("rules: khong field truong tinh, cau truc hop le Wazuh 4.14",
              rules_ok,
              f"{len(rule_ids)} rule id {min(rule_ids)}-{max(rule_ids)}")

        # 3. Regex decoder khớp mẫu FortiGate + OpenVPN. FortiGate một regex
        # duy nhất bóc đủ logdesc/action/status/user/srcip (không tách
        # decoder con vì luật một cấp + sibling khác tên không cùng chạy).
        fg_raw = next(e["raw"] for e in events if e["device_id"] == "fortigate-100d")
        fg_match = re.search(regexes["vtc-fortigate"], fg_raw)
        check("decoder FortiGate khop mau (logdesc/action/status/user/srcip)",
              bool(fg_match)
              and fg_match.groups() == ("Admin login failed", "login",
                                        "failed", "admin", "10.0.9.50"))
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

        # 10. Watchdog luat 11/12: im lang bi bat, tuoi khong bao, chong spam,
        #     hoi phuc co tin, dia day theo nguong 80/90.
        wd_dir = os.path.join(tmp, "watchdog")
        wd_raw = os.path.join(wd_dir, "raw")
        os.makedirs(os.path.join(wd_raw, "2026", "12", "19"))
        inv_path = os.path.join(wd_dir, "thiet-bi.csv")
        with open(inv_path, "w", encoding="utf-8") as fh:
            fh.write("device_id,ten,ip,vung_mang,cach_thu,uu_tien,"
                     "nguong_im_lang_phut,trang_thai\n")
            fh.write("fortigate-100d,FortiGate,10.0.2.1,bien,syslog-tcp,1,15,dang-thu\n")
            fh.write("openvpn,OpenVPN,10.0.2.2,bien,syslog-tcp,1,15,dang-thu\n")
            fh.write("winxp-upc,XP cu,10.0.7.20,uplink,syslog-tcp,2,0,dang-thu\n")
        now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
        fresh = os.path.join(wd_raw, "2026", "12", "19", "fortigate-100d.log")
        stale = os.path.join(wd_raw, "2026", "12", "19", "openvpn.log")
        open(fresh, "w").write("x\n")
        open(stale, "w").write("x\n")
        os.utime(fresh, (now.timestamp() - 60, now.timestamp() - 60))
        os.utime(stale, (now.timestamp() - 3600, now.timestamp() - 3600))
        state_path = os.path.join(wd_dir, "state.json")

        class FakeUsage:
            def __init__(self, percent):
                self.total = 1000
                self.used = int(percent * 10)
        alerts1 = watchdog.run_watchdog(
            inv_path, wd_raw, state_path, ["/raw"], now=now,
            usage_fn=lambda _p: FakeUsage(85))
        firing = {(a["rule_id"], a["device_id"]) for a in alerts1
                  if a["status"] == "firing"}
        check("watchdog: nguon im lang + dia 85% bi bat, nguon tuoi khong bao",
              firing == {(100011, "openvpn"), (100012, "/raw")},
              f"{sorted(firing)}")
        alerts2 = watchdog.run_watchdog(
            inv_path, wd_raw, state_path, ["/raw"], now=now,
            usage_fn=lambda _p: FakeUsage(85))
        check("watchdog: khong bao lap lan hai (chong spam)", alerts2 == [])
        os.utime(stale, (now.timestamp(), now.timestamp()))
        alerts3 = watchdog.run_watchdog(
            inv_path, wd_raw, state_path, ["/raw"], now=now,
            usage_fn=lambda _p: FakeUsage(50))
        recovered = {(a["rule_id"], a["device_id"]) for a in alerts3
                     if a["status"] == "recovered"}
        check("watchdog: hoi phuc co tin (nguon + dia)",
              recovered == {(100011, "openvpn"), (100012, "/raw")},
              f"{sorted(recovered)}")

        # 11. Alert-relay: sanitize loai IP/tai khoan/log goc, hang doi dia.
        relay = load_module("relay", "config/alert-relay/relay.py")
        dirty = {
            "rule_name": "Dang nhap sai tu 10.0.9.50 user=admin",
            "level": 10, "device": "fortigate-100d 192.168.1.1",
            "time": "2026-12-19T12:00:00+07:00", "status": "firing",
            "full_log": "raw secret log", "srcip": "10.0.9.50",
            "user": "admin", "detail": {"ip": "10.0.0.1"},
        }
        clean = relay.sanitize_alert(dirty)
        message = relay.format_message(clean)
        check("relay sanitize: chi ten luat/muc/thiet bi/gio, IP+user bi loai",
              set(clean) == {"rule_name", "level", "device", "time", "status"}
              and clean["level"] == "Cao"
              and "10.0.9.50" not in message and "192.168" not in message
              and "admin" not in message and "secret" not in message,
              message.replace("\n", " | "))
        queue = relay.DiskQueue(os.path.join(tmp, "relay-queue"))
        def fail_send(_text):
            raise OSError("mat mang")
        queued = relay.handle_alert(dirty, queue, send_fn=fail_send)
        sent_texts = []
        flushed = queue.flush(lambda t: sent_texts.append(t) or True)
        check("relay hang doi dia: mat mang xep hang, co mang gui bu",
              queued == "queued" and flushed == 1 and len(sent_texts) == 1
              and queue.pending() == [])

        # 12. custom-telegram phia manager chi trich truong duoc phep.
        custom = load_module("custom_telegram",
                             "config/wazuh/integrations/custom-telegram.py")
        extracted = custom.extract_alert({
            "timestamp": "2026-12-19T12:00:00+07:00",
            "rule": {"id": "100001", "level": 10,
                     "description": "Dang nhap sai lien tiep"},
            "agent": {"name": "MSSQL01"},
            "data": {"device_id": "openvpn", "srcip": "198.51.100.23",
                     "user": "tran.b"},
            "full_log": "raw log chua IP va user",
        })
        check("custom-telegram: trich dung truong, bo full_log/srcip/user",
              extracted["device"] == "openvpn" and extracted["level"] == 10
              and "full_log" not in extracted and "srcip" not in str(extracted)
              and "tran.b" not in str(extracted))

        # 13. Raw lifecycle: dry-run khong doi file, nen dung, xoa qua han
        #     co manifest + audit, giu file trong han/chua manifest/hom nay.
        lifecycle = load_module("raw_lifecycle", "scripts/raw-lifecycle.py")
        lc_raw = os.path.join(tmp, "lc-raw")
        lc_manifest = os.path.join(tmp, "lc-manifest")
        os.makedirs(lc_manifest)
        def lc_file(day, name, content="log line\n"):
            path = os.path.join(lc_raw, *day.split("-"), name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            return path
        today = date(2026, 12, 19)
        yesterday_file = lc_file("2026-12-18", "fortigate-100d.log")
        today_file = lc_file("2026-12-19", "fortigate-100d.log")
        dry = lifecycle.run_close(lc_raw, today, apply=False)
        check("lifecycle dry-run: co ke hoach nen, file khong doi",
              any(a["action"] == "compress" for a in dry)
              and os.path.isfile(yesterday_file)
              and not os.path.isfile(yesterday_file + ".gz"))
        lifecycle.run_close(lc_raw, today, apply=True)
        import gzip as _gzip
        with _gzip.open(yesterday_file + ".gz", "rt", encoding="utf-8") as fh:
            content_ok = fh.read() == "log line\n"
        check("lifecycle close: nen .gz dung noi dung, khong dung file hom nay",
              content_ok and not os.path.isfile(yesterday_file)
              and os.path.isfile(today_file))
        expired = lc_file("2025-01-01", "openvpn.log.gz")
        expired_no_manifest = lc_file("2025-01-02", "openvpn.log.gz")
        with open(os.path.join(lc_manifest, "manifest-2025-01-01.json"),
                  "w", encoding="utf-8") as fh:
            fh.write("{}")
        audit_path = os.path.join(tmp, "expire-audit.jsonl")
        lifecycle.run_expire(lc_raw, lc_manifest, today, retention_days=365,
                             apply=True, audit_path=audit_path)
        audit_lines = open(audit_path, encoding="utf-8").read().strip().splitlines()
        check("lifecycle expire: xoa qua han co manifest + audit, giu con lai",
              not os.path.isfile(expired)
              and os.path.isfile(expired_no_manifest)
              and os.path.isfile(today_file)
              and len(audit_lines) == 1
              and json.loads(audit_lines[0])["action"] == "expire-delete")

        # 14. ISM: JSON hop le, dry-run payload dung so ngay tu env.
        apply_ism = load_module("apply_ism", "scripts/apply-ism.py")
        payloads = dict(apply_ism.build_payloads(
            {"RETENTION_ALERTS_DAYS": "90", "RETENTION_ARCHIVES_DAYS": "21"}))
        def min_age(payload):
            return payload["policy"]["states"][0]["transitions"][0][
                "conditions"]["min_index_age"]
        check("ISM policy: alerts 90d, archives theo env 21d, pattern dung",
              min_age(payloads["vtc-alerts-retention"]) == "90d"
              and min_age(payloads["vtc-archives-retention"]) == "21d"
              and payloads["vtc-alerts-retention"]["policy"]["ism_template"][0]
                  ["index_patterns"] == ["wazuh-alerts-*"])

        # 15. Provision roles dry-run: viewer khong co archives.
        provision = load_module("provision_roles", "scripts/provision-roles.py")
        users = [{"username": "xem01", "role": "viewer"},
                 {"username": "dt01", "role": "mod"}]
        plan = {(m, p): payload for m, p, payload in provision.build_plan(users)}
        xem_patterns = plan[("PUT", "/_plugins/_security/api/roles/viewer")][
            "index_permissions"][0]["index_patterns"]
        dt_patterns = plan[("PUT", "/_plugins/_security/api/roles/mod")][
            "index_permissions"][0]["index_patterns"]
        check("provision-roles: viewer chi alerts, mod them archives",
              xem_patterns == ["wazuh-alerts-*"]
              and "wazuh-archives-*" in dt_patterns
              and ("PUT", "/_plugins/_security/api/internalusers/xem01") in plan)

        # 16. Bootstrap host: bash -n + dry-run ra ke hoach day du.
        boot = os.path.join(REPO, "scripts/bootstrap-host.sh")
        syntax = subprocess.run(["bash", "-n", boot],
                                capture_output=True, text=True)
        dry_run = subprocess.run(["bash", boot, "--dry-run"],
                                 capture_output=True, text=True)
        check("bootstrap-host: bash -n OK, dry-run co sysctl/ssh/ufw/docker",
              syntax.returncode == 0 and dry_run.returncode == 0
              and "vm.max_map_count=262144" in dry_run.stdout
              and "PermitRootLogin no" in dry_run.stdout
              and "ufw allow" in dry_run.stdout
              and "docker-ce" in dry_run.stdout)

        # 17. Relay HTTP noi bo: POST /alert co bi mat dung/sai, healthz.
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        relay.SHARED_SECRET = "test-secret"
        http_queue = relay.DiskQueue(os.path.join(tmp, "relay-http-queue"))
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            relay.make_handler(http_queue, send_fn=lambda _t: True))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        def post_alert(secret):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/alert",
                data=json.dumps(dirty).encode(),
                headers={"Content-Type": "application/json",
                         "X-Relay-Token": secret}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status
            except urllib.error.HTTPError as exc:
                return exc.code
        ok_status = post_alert("test-secret")
        bad_status = post_alert("sai")
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            health_ok = resp.status == 200
        server.shutdown()
        relay.SHARED_SECRET = ""
        check("relay HTTP: POST dung bi mat 202, sai 403, healthz OK",
              ok_status == 202 and bad_status == 403 and health_ok)

        # 18. measure_eps tren raw gia lap co so dem biet truoc:
        #     fortigate 3600 su kien trong 1 gio (dinh 1 eps/gio),
        #     openvpn 600 su kien cung gio, moi dong dung 100 byte ke ca \n.
        gd0_raw = os.path.join(tmp, "gd0-raw")
        day_dir = os.path.join(gd0_raw, "2026", "12", "19")
        os.makedirs(day_dir)
        def gd0_line(source, second):
            base = (f"2026-12-19T12:{second // 60:02d}:{second % 60:02d}+07:00 "
                    f"{source} su kien mau")
            return base.ljust(99) + "\n"
        with open(os.path.join(day_dir, "fortigate-100d.log"), "w",
                  encoding="utf-8") as fh:
            fh.writelines(gd0_line("fortigate-100d", s % 3600)
                          for s in range(3600))
        with open(os.path.join(day_dir, "openvpn.log"), "w",
                  encoding="utf-8") as fh:
            fh.writelines(gd0_line("openvpn", s) for s in range(600))
        # Envelope phai bi bo qua khi dem, khong tinh trung su kien.
        with open(os.path.join(day_dir, "fortigate-100d.envelope.log"), "w",
                  encoding="utf-8") as fh:
            fh.write("VTC1 device_id=fortigate-100d source_ip=10.0.2.1 "
                     "received_at=2026-12-19T12:00:00+07:00 | mau\n")
        measured = measure_eps.analyze(gd0_raw)
        rows = {r["source"]: r for r in measured["rows"]}
        fg = rows["fortigate-100d"]
        check("measure_eps: dem dung su kien, eps dinh, byte/su kien",
              measured["total_events"] == 4200
              and fg["events"] == 3600
              and abs(fg["eps_peak_hour"] - 1.0) < 0.01
              and abs(fg["bytes_per_event"] - 100) < 1
              and fg["parsed_ratio"] == 1.0
              and abs(measured["eps_avg_total"] - 4200 / 86400) < 0.001,
              f"tong {measured['total_events']} su kien, "
              f"fg dinh {fg['eps_peak_hour']:.2f} eps")
        est = measured["estimates"]
        daily = 4200 * 100  # 1 ngay do, byte tho/ngay
        check("measure_eps: uoc dung luong raw/archives/alerts dung bac",
              abs(est["archives_index_bytes"] - daily * 1.3 * 30 * 1.5) < 1
              and abs(est["alerts_index_bytes"]
                      - daily * 0.02 * 1.3 * 90 * 1.5) < 1
              and 0 < est["raw_gz_bytes"] < daily * 365 * 1.5
              and est["index_total_bytes"]
                  == est["archives_index_bytes"] + est["alerts_index_bytes"],
              f"archives {measure_eps.gb(est['archives_index_bytes']):.3f} GB, "
              f"raw gz {measure_eps.gb(est['raw_gz_bytes']):.3f} GB")
        report = measure_eps.render_markdown(measured)
        csv_path = os.path.join(tmp, "gd0-eps.csv")
        measure_eps.write_csv(measured, csv_path)
        check("measure_eps: bao cao markdown + CSV co du nguon",
              "fortigate-100d" in report and "openvpn" in report
              and "Ước lượng dung lượng" in report
              and len(open(csv_path, encoding="utf-8").readlines()) == 3)

        # 19. Compose collector tam GD0 hop le, dung tag da ghim, du cong thu.
        try:
            import yaml
            with open(os.path.join(REPO, "gd0/docker-compose.yml"),
                      encoding="utf-8") as fh:
                gd0_compose = yaml.safe_load(fh)
            services = gd0_compose["services"]
            syslog_image = services["syslog-ng"]["image"]
            ports = [str(p) for p in services["syslog-ng"]["ports"]]
            trap_ports = [str(p) for p in services["snmptrapd"]["ports"]]
            gd0_ok = (set(services) == {"syslog-ng", "snmptrapd"}
                      and "4.13.1" in syslog_image
                      and "latest" not in syslog_image
                      and {"514:514/udp", "514:514/tcp",
                           "6514:6514/tcp"} <= set(ports)
                      and trap_ports == ["162:162/udp"])
            gd0_detail = f"{sorted(services)}, image {syslog_image}"
        except ImportError:
            gd0_ok, gd0_detail = False, "thieu PyYAML (CI cai pyyaml)"
        check("gd0 compose YAML hop le, tag ghim, du cong 514/6514/162",
              gd0_ok, gd0_detail)

        # 20. Compose Coolify may dev: du service lat cat, bo proxy/backup/
        # node-exporter, named volume, gioi han tai nguyen nho, mat khau
        # chi la tham chieu bien moi truong, khong secret ghi cung.
        try:
            import yaml
            with open(os.path.join(REPO, "docker-compose.coolify.yml"),
                      encoding="utf-8") as fh:
                coolify_text = fh.read()
            coolify = yaml.safe_load(coolify_text)
            csvcs = coolify["services"]
            expected = {"init-wazuh-certs", "init-certs",
                        "init-indexer-users", "init-manager-config",
                        "syslog-ng", "snmptrapd", "wazuh.indexer",
                        "wazuh.manager", "wazuh.dashboard",
                        "integrity", "alert-relay"}
            ports_of = lambda name: [str(x) for x in
                                     csvcs[name].get("ports", [])]
            all_volumes = [str(v) for s in csvcs.values()
                           for v in s.get("volumes", [])]
            env_values = [str(v) for s in csvcs.values()
                          for v in (s.get("environment") or {}).values()]
            pw_env = [v for v in env_values if "PASSWORD" in v
                      or "SECRET" in v or "TOKEN" in v]
            coolify_ok = (
                set(csvcs) == expected
                and "proxy" not in csvcs and "backup" not in csvcs
                and "node-exporter" not in csvcs
                and {"514:514/udp", "514:514/tcp", "6514:6514/tcp"}
                    <= set(ports_of("syslog-ng"))
                and ports_of("snmptrapd") == ["162:162/udp"]
                and {"1514:1514/udp", "1514:1514/tcp", "1515:1515/tcp"}
                    <= set(ports_of("wazuh.manager"))
                and ports_of("wazuh.dashboard") == []
                and [str(x) for x in csvcs["wazuh.dashboard"]["expose"]]
                    == ["5601"]
                and not any(v.startswith("/data") for v in all_volumes)
                and "1g" in str(csvcs["wazuh.indexer"]["environment"]
                                ["OPENSEARCH_JAVA_OPTS"])
                and "0.0.5" in str(csvcs["init-wazuh-certs"]["build"]["args"])
                and "latest" not in coolify_text
                and pw_env and all(v.startswith("${") for v in pw_env)
                and "SecretPassword" not in coolify_text)
            coolify_detail = f"{len(csvcs)} service, {len(pw_env)} bien mat khau dang tham chieu"
        except ImportError:
            coolify_ok, coolify_detail = False, "thieu PyYAML (CI cai pyyaml)"
        check("coolify compose: lat cat du, cong dung, khong secret ghi cung",
              coolify_ok, coolify_detail)

        # 20b. Coolify khong cap bind-mount tu repo, ke ca thu muc
        # (deploy 20/12/2026: file don le thanh thu muc, thu muc thanh
        # volume rong): compose Coolify khong con volume nguon ./ nao,
        # cau hinh bake vao image qua Dockerfile.
        try:
            file_mounts = [v for v in all_volumes
                           if v.startswith("./")]
            bake_expect = {
                "config/coolify/Dockerfile.certs-generator":
                    "COPY config/wazuh/certs.yml /config/certs.yml",
                "config/coolify/Dockerfile.init-indexer-users":
                    "/tmpl/internal_users.yml.tmpl",
                "config/coolify/Dockerfile.init-manager":
                    "/opt/vtc-log/merge-ossec.py",
                "config/coolify/Dockerfile.syslog-ng":
                    "COPY config/syslog-ng/syslog-ng.conf "
                    "/etc/syslog-ng/syslog-ng.conf",
                "config/coolify/Dockerfile.indexer":
                    "/usr/share/wazuh-indexer/config/opensearch.yml",
                "config/coolify/Dockerfile.dashboard":
                    "/usr/share/wazuh-dashboard/config/"
                    "opensearch_dashboards.yml",
                "config/snmptrapd/Dockerfile":
                    "COPY snmptrapd.conf /etc/snmp/snmptrapd.conf",
                "config/coolify/Dockerfile.manager":
                    "/var/ossec/data_tmp/permanent/var/ossec/"
                    "integrations/custom-telegram.py",
                "config/coolify/Dockerfile.init-manager":
                    "COPY config/wazuh/decoders/ /opt/vtc-log/decoders/",
                "config/coolify/Dockerfile.integrity":
                    "COPY scripts/ /opt/vtc-log/scripts/",
            }
            init_volumes = [str(v) for v in
                            csvcs["init-manager-config"].get(
                                "volumes", [])]
            bake_ok = (not file_mounts
                       and "filebeat-etc:/etc/filebeat" in all_volumes
                       and "filebeat-etc" in coolify["volumes"]
                       and "filebeat-etc:/mnt/filebeat-etc"
                           in init_volumes
                       and "wazuh-filebeat:/mnt/filebeat-data"
                           in init_volumes)
            for df, needle in bake_expect.items():
                with open(os.path.join(REPO, df), encoding="utf-8") as fh:
                    bake_ok = bake_ok and needle in fh.read()
            bake_detail = f"file_mounts={file_mounts}, {len(bake_expect)} Dockerfile bake"
        except Exception as exc:  # noqa: BLE001
            bake_ok, bake_detail = False, f"loi doc file: {exc}"
        check("coolify: khong bind-mount ./, cau hinh bake vao image",
              bake_ok, bake_detail)

        # 20b. init-indexer-users luon sinh lai internal_users.yml tu
        # env: named volume duoc Docker chep san file mac dinh cua
        # image, giu file cu la giu mat khau mac dinh Wazuh (401).
        init_users = open(os.path.join(REPO, "config/coolify/init-indexer-users.sh"), encoding="utf-8").read()
        check("coolify: init-indexer-users luon sinh lai internal_users",
              "da co, giu nguyen" not in init_users
              and "cp -an" in init_users)

        # 20c. ${RAWMSG} chi co noi dung khi source khai
        # store-raw-message; thieu la raw rong (vấp 20/12/2026).
        for conf in ("config/syslog-ng/syslog-ng.conf",
                     "collector-kh/syslog-ng.conf"):
            text = open(os.path.join(REPO, conf), encoding="utf-8").read()
            check("syslog-ng store-raw-message: " + conf,
                  text.count("flags(no-parse")
                  == text.count("flags(no-parse store-raw-message)"))

        # 20d. Filebeat archives phai bat ca o init lan ban goc image.
        init_mgr = open(os.path.join(REPO, "config/coolify/init-manager.sh"),
                        encoding="utf-8").read()
        docker_mgr = open(os.path.join(REPO, "config/coolify/Dockerfile.manager"),
                          encoding="utf-8").read()
        check("coolify: filebeat archives bat o init + image manager",
              "da bat filebeat archives" in init_mgr
              and "archives enabled" in docker_mgr)

        # 20e. proview-poll cron trong integrity: community phai cap
        # cho integrity (ca hai compose), khong phai wazuh.manager;
        # image integrity phai co snmpget (vap 22/12/2026).
        try:
            import yaml
            with open(os.path.join(REPO, "docker-compose.yml"),
                      encoding="utf-8") as fh:
                official = yaml.safe_load(fh)
            poll_ok = (
                "SNMP_COMMUNITY" in csvcs["integrity"]["environment"]
                and "SNMP_COMMUNITY" not in
                csvcs["wazuh.manager"]["environment"]
                and "SNMP_COMMUNITY" in
                official["services"]["integrity"]["environment"]
                and "net-snmp-tools" in open(os.path.join(
                    REPO, "config/coolify/Dockerfile.integrity"),
                    encoding="utf-8").read()
                and "net-snmp-tools" in open(os.path.join(
                    REPO, "config/integrity/Dockerfile"),
                    encoding="utf-8").read())
        except Exception:  # noqa: BLE001
            poll_ok = False
        check("proview-poll: community o integrity + co snmpget",
              poll_ok)

        # 21. merge-ossec.py: idempotent tren ossec.conf mau, giu remote
        # secure mac dinh, khong nhan doi global/remote/integration.
        merge_mod = load_module("merge_ossec", "config/coolify/merge-ossec.py")
        sample_conf = (
            "<ossec_config>\n"
            "  <global><jsonout_output>yes</jsonout_output>"
            "<logall_json>no</logall_json></global>\n"
            "  <alerts><log_alert_level>3</log_alert_level></alerts>\n"
            "  <remote><connection>secure</connection><port>1514</port>"
            "</remote>\n"
            "  <auth><disabled>no</disabled><port>1515</port></auth>\n"
            "</ossec_config>\n")
        merged_once = merge_mod.merge(sample_conf)
        merged_twice = merge_mod.merge(merged_once)
        check("merge-ossec idempotent, logall_json + 15140 + integration",
              merged_once == merged_twice
              and "<logall_json>yes</logall_json>" in merged_once
              and merged_once.count("<port>15140</port>") == 1
              and merged_once.count("custom-telegram") == 1
              and merged_once.count("<global>") == 1
              and "<connection>secure</connection>" in merged_once)

        # 22. internal_users template khong hash that; config indexer/
        # dashboard/certs YAML hop le dung duong dan cert; script init
        # cu phap sh dung.
        tmpl = open(os.path.join(
            REPO, "config/wazuh/indexer/internal_users.yml.tmpl"),
            encoding="utf-8").read()
        bcrypt_re = re.compile(r"\$2[aby]\$\d{2}\$")
        try:
            import yaml
            indexer_yml = yaml.safe_load(open(os.path.join(
                REPO, "config/wazuh/indexer/wazuh.indexer.yml"),
                encoding="utf-8"))
            dashboard_yml = yaml.safe_load(open(os.path.join(
                REPO, "config/wazuh/dashboard/opensearch_dashboards.yml"),
                encoding="utf-8"))
            certs_yml = yaml.safe_load(open(os.path.join(
                REPO, "config/wazuh/certs.yml"), encoding="utf-8"))
            node_names = {n["name"] for group in
                          certs_yml["nodes"].values() for n in group}
            config_ok = (
                "__ADMIN_HASH__" in tmpl
                and "__KIBANASERVER_HASH__" in tmpl
                and not bcrypt_re.search(tmpl)
                and indexer_yml["node.name"] == "wazuh.indexer"
                and indexer_yml["discovery.type"] == "single-node"
                and indexer_yml[
                    "plugins.security.ssl.http.pemcert_filepath"].startswith(
                    "/usr/share/wazuh-indexer/config/certs/")
                and dashboard_yml["server.port"] == 5601
                and dashboard_yml["opensearch.hosts"]
                    == "https://wazuh.indexer:9200"
                and node_names == {"wazuh.indexer", "wazuh.manager",
                                   "wazuh.dashboard"})
        except ImportError:
            config_ok = False
        sh_ok = all(subprocess.run(
            ["sh", "-n", os.path.join(REPO, "config/coolify", name)],
            capture_output=True).returncode == 0
            for name in ("init-certs.sh", "init-indexer-users.sh",
                         "init-manager.sh"))
        check("internal_users template khong hash that, config Wazuh hop le",
              config_ok and sh_ok,
              "admin+kibanaserver placeholder, cert dung duong dan")

        # 23. syslog-ng: hai destination cung dich wazuh.manager:15140
        # phai co persist-name tuong minh khac nhau (ten tu dong trung
        # nhau lam syslog-ng chet khi parse, deploy 20/12/2026);
        # Dockerfile.syslog-ng entrypoint thang, khong wrapper in env.
        main_conf = open(os.path.join(
            REPO, "config/syslog-ng/syslog-ng.conf"),
            encoding="utf-8").read()
        kh_conf = open(os.path.join(
            REPO, "collector-kh/syslog-ng.conf"),
            encoding="utf-8").read()
        syslog_df = open(os.path.join(
            REPO, "config/coolify/Dockerfile.syslog-ng"),
            encoding="utf-8").read()
        check("syslog-ng persist-name tuong minh, entrypoint khong dump env",
              'persist-name("d_wazuh")' in main_conf
              and 'persist-name("d_wazuh_passthrough")' in main_conf
              and 'persist-name("d_hanoi")' in kh_conf
              and 'ENTRYPOINT ["syslog-ng", "-F", "--stderr", "-f", '
                  '"/etc/syslog-ng/syslog-ng.conf"]' in syslog_df
              and "CMD []" in syslog_df,
              "d_wazuh + d_wazuh_passthrough + d_hanoi")

        # 24. init-manager.sh tren thu muc tam: volume etc da co
        # ossec.conf merge nhung thieu internal_options.conf phai tu
        # lanh (chep bo sung tu cay permanent, khong ghi de file da
        # co), decoders/rules bake chep vao etc, chay lai idempotent.
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "permanent-etc")
            dst = os.path.join(tmp, "volume-etc")
            dec = os.path.join(tmp, "decoders")
            rul = os.path.join(tmp, "rules")
            fb_src = os.path.join(tmp, "image-filebeat-etc")
            fb_dst = os.path.join(tmp, "volume-filebeat-etc")
            fb_data = os.path.join(tmp, "volume-filebeat-data")
            for d in (src, dst, dec, rul, fb_src, fb_dst, fb_data):
                os.makedirs(d)
            with open(os.path.join(fb_src, "filebeat.yml"), "w") as fh:
                fh.write("#username:\n#password:\n")
            with open(os.path.join(fb_src, "wazuh-template.json"),
                      "w") as fh:
                fh.write('{"template": "goc"}\n')
            # Trang thai volume cu: filebeat.yml da bi sed, keystore
            # cu o ca hai noi, kem file khac phai duoc giu nguyen.
            with open(os.path.join(fb_dst, "filebeat.yml"), "w") as fh:
                fh.write("username: 'admin'\npassword: 'cu'\n")
            with open(os.path.join(fb_dst, "filebeat.keystore"),
                      "w") as fh:
                fh.write("keystore-cu")
            with open(os.path.join(fb_data, "filebeat.keystore"),
                      "w") as fh:
                fh.write("keystore-cu")
            with open(os.path.join(fb_dst, "giu-nguyen.txt"), "w") as fh:
                fh.write("etc-sentinel")
            with open(os.path.join(fb_data, "registry.json"), "w") as fh:
                fh.write("data-sentinel")
            with open(os.path.join(src, "ossec.conf"), "w") as fh:
                fh.write(sample_conf)
            with open(os.path.join(src, "internal_options.conf"),
                      "w") as fh:
                fh.write("integratord.level=1\n")
            with open(os.path.join(dst, "ossec.conf"), "w") as fh:
                fh.write(merged_once)
            with open(os.path.join(dec, "local_decoder.xml"), "w") as fh:
                fh.write("<decoder/>\n")
            with open(os.path.join(rul, "local_rules.xml"), "w") as fh:
                fh.write("<group/>\n")
            env = dict(os.environ, ETC_DIR=dst, SRC_ETC_DIR=src,
                       DECODERS_DIR=dec, RULES_DIR=rul,
                       FILEBEAT_ETC_DIR=fb_dst,
                       SRC_FILEBEAT_ETC_DIR=fb_src,
                       FILEBEAT_DATA_DIR=fb_data,
                       MERGE_SCRIPT=os.path.join(
                           REPO, "config/coolify/merge-ossec.py"))
            script = os.path.join(REPO, "config/coolify/init-manager.sh")
            run1 = subprocess.run(["sh", script], env=env,
                                  capture_output=True, text=True)
            healed = open(os.path.join(
                dst, "internal_options.conf")).read()
            # Sua tay file da co + decoder moi, chay lai: file sua tay
            # giu nguyen, decoder cap nhat, ossec.conf khong nhan doi.
            with open(os.path.join(dst, "internal_options.conf"),
                      "w") as fh:
                fh.write("integratord.level=2\n")
            with open(os.path.join(dec, "local_decoder.xml"), "w") as fh:
                fh.write("<decoder>v2</decoder>\n")
            run2 = subprocess.run(["sh", script], env=env,
                                  capture_output=True, text=True)
            final_conf = open(os.path.join(dst, "ossec.conf")).read()
            fb_yml_reset = open(os.path.join(
                fb_dst, "filebeat.yml")).read()
            fb_tmpl_reset = open(os.path.join(
                fb_dst, "wazuh-template.json")).read()
            # Lan 3: image khong co ban goc filebeat.yml o dau ca
            # (deploy that 20/12/2026 init fail exit 1 vi doi
            # /etc/filebeat/filebeat.yml). Script phai thanh cong,
            # xoa sach file da sinh + keystore trong volume, giu
            # sentinel, de 0-wazuh-init tu chep ban goc.
            os.remove(os.path.join(fb_src, "filebeat.yml"))
            os.remove(os.path.join(fb_src, "wazuh-template.json"))
            for stale in (os.path.join(fb_dst, "filebeat.keystore"),
                          os.path.join(fb_data, "filebeat.keystore")):
                with open(stale, "w") as fh:
                    fh.write("keystore-cu")
            env3 = dict(env, SRC_FILEBEAT_CANDIDATES=fb_src)
            run3 = subprocess.run(["sh", script], env=env3,
                                  capture_output=True, text=True)
            fb_cleared = (
                not os.path.exists(os.path.join(fb_dst, "filebeat.yml"))
                and not os.path.exists(os.path.join(
                    fb_dst, "wazuh-template.json"))
                and not os.path.exists(os.path.join(
                    fb_dst, "filebeat.keystore"))
                and not os.path.exists(os.path.join(
                    fb_data, "filebeat.keystore")))
            # Lan 4: ban goc nam trong cay permanent (ung vien dau
            # tien) thi phai duoc chep vao volume.
            fb_perm = os.path.join(tmp, "permanent-filebeat")
            os.makedirs(fb_perm)
            with open(os.path.join(fb_perm, "filebeat.yml"), "w") as fh:
                fh.write("# ban goc permanent\n")
            env4 = dict(env, SRC_FILEBEAT_CANDIDATES=fb_perm + ":" + fb_src)
            run4 = subprocess.run(["sh", script], env=env4,
                                  capture_output=True, text=True)
            check("init-manager tu lanh etc, reset Filebeat, idempotent",
                  run1.returncode == 0 and run2.returncode == 0
                  and run3.returncode == 0 and fb_cleared
                  and run4.returncode == 0
                  and open(os.path.join(
                      fb_dst, "filebeat.yml")).read()
                      == "# ban goc permanent\n"
                  and healed == "integratord.level=1\n"
                  and open(os.path.join(
                      dst, "internal_options.conf")).read()
                      == "integratord.level=2\n"
                  and open(os.path.join(
                      dst, "decoders/local_decoder.xml")).read()
                      == "<decoder>v2</decoder>\n"
                  and os.path.isfile(os.path.join(
                      dst, "rules/local_rules.xml"))
                  and final_conf.count("<port>15140</port>") == 1
                  and final_conf.count("custom-telegram") == 1
                  and fb_yml_reset == "#username:\n#password:\n"
                  and fb_tmpl_reset == '{"template": "goc"}\n' 
                  and open(os.path.join(
                      fb_dst, "giu-nguyen.txt")).read()
                      == "etc-sentinel"
                  and open(os.path.join(
                      fb_data, "registry.json")).read()
                      == "data-sentinel",
                  f"rc={run1.returncode}/{run2.returncode}/"
                  f"{run3.returncode}/{run4.returncode}")


    passed = sum(RESULTS)
    print(f"\nKet qua: {passed}/{len(RESULTS)} PASS")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
