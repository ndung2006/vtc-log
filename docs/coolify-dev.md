# Build thử vtc-log trên Coolify máy dev (project VTCLOG)

> **Cảnh báo phạm vi.** Máy dev này đang chạy chung nhiều project
> (DEV/EPG/TSHT/VTCAIO). Bản build ở đây chỉ để kiểm chứng GĐ0 (đo tải,
> lấy mẫu) và lát cắt dọc GĐ1 (Docker/Wazuh chạy thật lần đầu) bằng
> **dữ liệu thử**. Không dùng máy dev cho log chính thức, không trỏ log
> thật lưu dài hạn vào đây, không mở dashboard bản thử ra Internet với
> tài khoản thử. Ai có quyền admin Coolify này là có quyền root trên
> host và xóa được mọi volume log. Hệ chính thức vẫn là
> `docker-compose.yml` trên máy riêng log-hn-01 trong VLAN quản trị;
> khi máy về, chuyển nguyên cấu hình trong repo sang, không mang theo
> dữ liệu thử.

File compose của bản thử: `docker-compose.coolify.yml` ở gốc repo.
Khác bản chính thức: bỏ proxy nginx 443 (Traefik của Coolify giữ
80/443), bỏ backup restic + node-exporter, named volume thay bind
mount `/data`, giới hạn tài nguyên nhỏ cho máy dev 16 GB dùng chung (indexer heap 1g/mem 2560M,
manager 1536M, dashboard 768M, syslog-ng 256M, còn lại 256–512M).

**Không bind-mount gì từ repo trên Coolify, kể cả thư mục.**
Coolify biến mount một file từ repo (vd
`./config/wazuh/certs.yml:/config/certs.yml`) thành thư mục, làm
container chết lúc khởi động — deploy đầu tiên 20/12/2026
`init-wazuh-certs` exit 1 với log `cp: omitting directory
'/config/certs.yml'` + `ERROR: Config file not found.` Redeploy
cùng ngày cho thấy bind-mount **thư mục** cũng không được cấp:
decoders/rules/integrations của manager và scripts/inventory/ism
của integrity thành volume rỗng/không ghi được, entrypoint manager
chết ở `0-wazuh-init` khi chép integrations. Vì vậy mọi cấu hình
của bản thử bake vào image bằng `config/coolify/Dockerfile.*`
(certs.yml, script init + internal_users template, syslog-ng.conf,
opensearch.yml, opensearch_dashboards.yml; `custom-telegram.py`
bake vào cây permanent của image manager để entrypoint tự cài đặt,
decoders/rules bake vào image init-manager để init chép vào volume
etc mỗi lần chạy, scripts/inventory/ism bake vào image integrity;
snmptrapd.conf bake trong `config/snmptrapd/Dockerfile`). Compose
Coolify không còn volume nguồn `./` nào — test offline khẳng định
điều này. Hệ quả vận hành: đổi cấu hình là sửa repo, push GitHub
rồi **redeploy để Coolify build lại image**, sửa file trên host
không có tác dụng.

Hai lỗi cùng đợt redeploy 20/12/2026 đã sửa trong repo:

- **syslog-ng chết khi parse config**: hai destination `d_wazuh` và
  `d_wazuh_passthrough` cùng trỏ `wazuh.manager:15140` nên
  persist-name tự động trùng nhau (`Automatic assignment of persist
  names failed`). Đã đặt `persist-name()` tường minh khác nhau cho
  cả hai (và `d_hanoi` ở collector Khánh Hòa; cấu hình GĐ0 chỉ có
  destination file khác tên, không trùng). Đồng thời
  `Dockerfile.syslog-ng` đặt entrypoint riêng chạy thẳng
  `syslog-ng -F --stderr -f /etc/syslog-ng/syslog-ng.conf`, bỏ
  wrapper mặc định của image balabit vốn in toàn bộ biến môi trường
  ra log mỗi lần start (đã lộ mật khẩu thử trong log container —
  mật khẩu thử phải xoay sau sự cố này, và log cũ coi như đã lộ).
- **Manager chết ở entrypoint s6**: ngoài integrations rỗng ở trên,
  `1-config-filebeat` không đọc được `/etc/filebeat/filebeat.yml`
  vì compose thiếu volume `filebeat-etc:/etc/filebeat` (mẫu
  single-node chính thức có cả `filebeat_etc` và `filebeat_var`),
  và integratord thiếu `etc/internal_options.conf` trong volume
  `wazuh-etc`. Đã thêm volume filebeat-etc; `init-manager.sh` lấy
  etc mặc định từ cây permanent của image
  (`/var/ossec/data_tmp/permanent/var/ossec/etc`, fallback
  `/var/ossec/etc`) và chép bổ sung mọi file còn thiếu vào volume
  mà không ghi đè file đã có, nên volume cũ đã có `ossec.conf`
  merge nhưng thiếu file mặc định sẽ tự lành khi redeploy, không
  cần xóa volume.
- **Manager treo ở `1-config-filebeat` khi redeploy trên volume
  cũ**: log dừng ở `Configuring SSL verification mode.` sau
  `Customize Elasticsearch output IP` / `Configuring username.` /
  `Configuring password.`, trong khi lần dựng sạch volume bước này
  qua được. Đã kiểm chứng script gốc ở tag `v4.14.11`
  ([1-config-filebeat](https://github.com/wazuh/wazuh-docker/blob/v4.14.11/build-docker-images/wazuh-manager/config/etc/cont-init.d/1-config-filebeat)):
  sau dòng SSL, script chỉ `sed` tiếp
  `ssl.certificate_authorities`, `ssl.certificate`, `ssl.key` vào
  `/etc/filebeat/filebeat.yml` rồi `chmod`/`chown` — **không gọi
  `filebeat keystore`**, thông tin đăng nhập indexer được `sed`
  thẳng vào YAML. Giả thuyết keystore chờ xác nhận ghi đè vì vậy
  không khớp script này (keystore của Filebeat nằm ở thư mục
  `path.data`, mặc định `/var/lib/filebeat`, và lệnh `add` cần
  `--force` mới ghi đè khóa cũ —
  [tài liệu Beats](https://www.elastic.co/docs/reference/beats/filebeat/keystore)
  — nhưng script không dùng tới). Cơ chế treo chính xác chưa kiểm
  chứng được từ log hiện có. Cách sửa an toàn đã áp: 
  `init-manager-config` gắn thêm volume `filebeat-etc` và
  `wazuh-filebeat`, mỗi lần chạy reset đúng `filebeat.yml` +
  `wazuh-template.json` và xóa `filebeat.keystore` cũ nếu có,
  giữ nguyên mọi file khác (registry/dữ liệu Filebeat, log, chỉ
  mục không đụng tới), để `1-config-filebeat` luôn chạy trên
  trạng thái như lần đầu. Lưu ý bản gốc `filebeat.yml` **không**
  nằm sẵn ở `/etc/filebeat` trong image — bản sửa đầu tiên đòi
  file đó nên init fail exit 1 (`thieu /etc/filebeat/filebeat.yml
  trong image`, redeploy 20/12/2026); `0-wazuh-init` của manager
  mới chép bản gốc từ cây permanent vào volume lúc khởi động
  (log `Updating /etc/filebeat/filebeat.yml`). Vì vậy
  `init-manager.sh` dò bản gốc ở các đường dẫn ứng viên trong
  cây permanent (`/var/ossec/data_tmp/permanent/etc/filebeat`,
  `/var/ossec/data_tmp/permanent/filebeat`) rồi mới tới
  `/etc/filebeat`; không tìm thấy thì xóa file đã sinh trong
  volume và để `0-wazuh-init` tự chép bản gốc như lần dựng
  sạch, không fail. Test offline chạy `init-manager.sh` trên
  thư mục tạm khẳng định cả ba trường hợp: có bản gốc thì reset
  về bản gốc, không có bản gốc vẫn thành công và dọn đúng file,
  file sentinel còn nguyên.
- **Manager chết ở analysisd vì decoder lồng hai cấp**:
  `ERROR: (2101): Parent decoder name invalid: 'vtc-fortigate'` —
  Wazuh chỉ cho một cấp decoder con, decoder con không làm cha được.
  `vtc-fortigate-user`/`vtc-fortigate-action` từng là con của
  `vtc-fortigate` (đã là con của `vtc-envelope`). Đã gộp FortiGate
  thành một decoder con trực tiếp của `vtc-envelope` với một regex
  bóc đủ logdesc/action/status/user/srcip, và thêm
  `use_own_name=true` cho decoder con (thiếu nó sự kiện mang tên
  `vtc-envelope`, rules `decoded_as` không khớp). Test offline có
  khẳng định cấu trúc một cấp để không tái phát.
- **Manager chết ở analysisd vì regex decoder sai phương ngữ**
  (vòng 3): `ERROR: (1452): Syntax error on regex: '^(.+)
  openvpn\[\d+\]: ((\S+/)?(\S+):\d+)? ?(.+)$'` rồi
  `(2101): Parent decoder name invalid: 'vtc-openvpn'`. Regex trong
  log không trùng nguyên văn regex `vtc-openvpn` trong
  `local_decoder.xml` — đó là dạng PCRE2 của decoder openvpn có sẵn
  trong ruleset; điểm chung là cả hai đều viết theo PCRE (`.+`, `?`,
  `[^"]+`, `\[`, `\|`) trong khi `prematch`/`regex` mặc định biên
  dịch bằng OSRegex, phương ngữ riêng của Wazuh: `+`/`*` chỉ đứng
  sau biểu thức gạch chéo (`\S+` được, `.+`/`[^"]+` không), không
  có `?`, không alternation trong nhóm, `.` là dấu chấm literal.
  Tên `vtc-openvpn` không xung đột decoder có sẵn (tiền tố `vtc-`);
  lỗi 2101 là hệ quả decoder không nạp được vì regex hỏng. Đã khai
  `type="pcre2"` cho mọi `prematch`/`regex` của 3 decoder và mọi
  thẻ `field` trong `local_rules.xml` (field cũng mặc định osregex,
  mẫu `^(admin|root|...)$` không hợp lệ OSRegex). Test offline có
  khẳng định mọi thẻ này đều `type="pcre2"`. Khi viết decoder mới:
  hoặc khai `type="pcre2"`, hoặc viết thuần OSRegex — đừng trộn.
- **Manager chết ở analysisd vì `<field>` trên trường tĩnh**
  (vòng 4): `Failure to read rule 100005. Field 'srcuser' is
  static.` + `CRITICAL: (1220)` nạp `local_rules.xml`. Trường tĩnh
  của Wazuh (srcuser/dstuser/user/srcip/dstip/srcport/dstport/id/
  url/action/status/system_name/hostname/program_name/protocol/
  data/extra_data/location) không so bằng `<field name=...>` được;
  `<field>` chỉ cho trường động (`vtc.device_id`,
  `win.system.eventID`). Rules syntax cũng không có thẻ
  `<srcuser>` để so giá trị — chỉ có `<user>` (nhận
  `type="pcre2"`). Đã sửa: decoder bóc tài khoản đăng nhập vào
  `user` (alias dstuser, description dùng `$(dstuser)`), luật
  100005 so bằng `<user type="pcre2">`. Rà kèm toàn bộ rules:
  `match` là sregex (`.*` là literal) nên mẫu `blocked.*threat`
  ở luật 100007 chuyển sang `<regex type="pcre2">`; các điểm còn
  lại (id local 100000+, level, `if_sid`/`if_matched_sid` +
  frequency/timeframe, `decoded_as`, group) hợp lệ. Test offline
  khẳng định không còn `<field>` cho trường tĩnh và cấu trúc
  rules hợp lệ.

## Điều kiện trước khi deploy

1. **RAM/ổ đĩa máy dev**: tổng giới hạn bản thử khoảng 5,6 GB RAM
   (indexer 2560M + manager 1536M + dashboard 768M + syslog-ng 256M +
   integrity 512M + snmptrapd/alert-relay 256M mỗi cái) cộng phần các
   project khác đang chạy. Máy ít RAM hơn thì giảm qua biến môi
   trường `INDEXER_HEAP`/`INDEXER_MEMORY`/`MANAGER_MEMORY`/
   `DASHBOARD_MEMORY`/`SYSLOGNG_MEMORY` (vd heap 1g, indexer 2G,
   manager 1G) trước khi deploy; heap indexer không vượt quá một nửa
   giới hạn RAM của container indexer. Ổ đĩa trống tối thiểu khoảng
   30 GB cho image + chỉ mục thử (image Wazuh lớn, manager còn tải
   thêm cơ sở dữ liệu lỗ hổng).
2. **vm.max_map_count**: indexer (OpenSearch) yêu cầu host đặt
   `vm.max_map_count=262144`. Kiểm tra trên máy dev:
   `sysctl vm.max_map_count`. Nếu nhỏ hơn, indexer sẽ chết lúc khởi
   động với lỗi bootstrap check. `discovery.type: single-node` trong
   `config/wazuh/indexer/wazuh.indexer.yml` **không** bỏ yêu cầu này
   vì `network.host: 0.0.0.0` không phải loopback. Cách xử lý đúng là
   người quản trị máy dev đặt một lần:
   `echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf && sudo sysctl --system`.
   Đây là thay đổi host dùng chung, cần người phụ trách máy dev đồng ý;
   không tự ý sửa từ container.
3. **Cổng trống trên host**: 514/udp+tcp, 6514/tcp, 162/udp,
   1514/udp+tcp, 1515/tcp. Kiểm tra xung đột với project khác:
   `ss -tulnp | grep -E ':(514|6514|162|1514|1515)\b'`. Cổng 80/443 do
   Traefik của Coolify giữ, dashboard chỉ expose 5601 trong mạng
   compose, không publish ra host. Indexer 9200 và API manager 55000
   không publish.
4. **Egress lần đầu**: kéo image từ Docker Hub và container
   `init-wazuh-certs` tải công cụ sinh cert từ `packages.wazuh.com`.
   Máy dev không ra Internet được thì bước sinh cert sẽ fail.
5. Repo `ndung2006/vtc-log` nhánh `main` phải chứa
   `docker-compose.coolify.yml` và thư mục `config/coolify/`,
   `config/wazuh/indexer/`, `config/wazuh/dashboard/` (kiểm tra trên
   GitHub trước khi tạo resource).

## Tạo resource trong Coolify

1. Vào project **VTCLOG** → environment **production** → **+ New** →
   **Docker Compose** (nguồn GitHub).
2. Chọn GitHub source đã kết nối, repo `ndung2006/vtc-log`, branch
   `main`.
3. **Docker Compose Location**: `/docker-compose.coolify.yml`
   (không dùng `docker-compose.yml` mặc định, đó là bản máy riêng).
4. Điền biến môi trường (mục dưới), lưu lại.
5. Gắn domain cho dashboard: trong resource, mục Domains của service
   `wazuh.dashboard`, đặt domain nội bộ (vd `vtclog.<domain-nội-bộ>`)
   với cổng **5601**. Chỉ dùng domain nội bộ/VPN; không gắn domain
   public. Nếu chưa có domain, bỏ qua bước này và kiểm tra dashboard
   qua cổng nội bộ bằng lệnh ở mục kiểm tra.
6. **Tắt auto-deploy**: trong cấu hình resource, tắt "Auto Deploy"
   (webhook GitHub) để mỗi lần push không tự redeploy stack log;
   nâng cấp là việc thủ công có kiểm soát như thiết kế.
7. Bấm **Deploy** và theo dõi log từng container theo thứ tự dưới.

## Biến môi trường cần điền trong Coolify

Bắt buộc (không ghi vào repo, sinh mật khẩu mạnh riêng cho bản thử,
không dùng lại mật khẩu hệ thống thật):

| Biến | Ý nghĩa |
|---|---|
| `WAZUH_INDEXER_PASSWORD` | Mật khẩu `admin` của indexer, cũng là mật khẩu đăng nhập dashboard lần đầu. Init băm bằng `hash.sh` của image indexer, ghi `internal_users.yml` vào volume; repo không chứa hash. |
| `WAZUH_API_PASSWORD` | Mật khẩu tài khoản `wazuh-wui` gọi API manager (dashboard dùng). Wazuh yêu cầu có chữ hoa, chữ số và ký tự đặc biệt. |
| `RELAY_SHARED_SECRET` | Bí mật dùng chung manager/watchdog → alert-relay (header `X-Relay-Token`). |

Tùy chọn:

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `WAZUH_DASHBOARD_PASSWORD` | dùng chung `WAZUH_INDEXER_PASSWORD` | Mật khẩu `kibanaserver` (dashboard nối indexer). Bản thử dùng chung được; hệ chính thức tách riêng. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | trống | Để trống thì alert-relay xếp cảnh báo vào hàng đợi đĩa, không crash; điền token bot thử + nhóm thử khi muốn kiểm chứng Telegram. Không dùng nhóm KTCN thật cho log thử. |
| `INDEXER_HEAP`, `INDEXER_MEMORY`, `MANAGER_MEMORY`, `DASHBOARD_MEMORY`, `SYSLOGNG_MEMORY` | 1g/2560M/1536M/768M/256M | Chỉnh theo RAM thật máy dev. |
| `WAZUH_VERSION`, `SYSLOGNG_VERSION`, `ALPINE_VERSION`, `CERTS_GENERATOR_VERSION` | 4.14.11/4.13.1/3.24.4/0.0.5 | Tag đã ghim; không đổi sang `latest`. |

Lưu ý mật khẩu indexer: chỉ áp dụng ở lần khởi động đầu (indexer nạp
`internal_users.yml` vào chỉ mục bảo mật một lần). Đổi biến môi
trường về sau không tự đổi mật khẩu; muốn đổi phải xóa volume
`indexer-data` + `indexer-security` và deploy lại (mất dữ liệu thử),
hoặc đổi bằng API bảo mật của indexer.

## Thứ tự khởi động kỳ vọng

1. `init-wazuh-certs` (wazuh-certs-generator:0.0.5,
   `CERT_TOOL_VERSION=4.14`, đọc `config/wazuh/certs.yml`) sinh cert
   vào volume `wazuh-certs` rồi thoát với mã 0.
2. `init-certs` chia cert cho manager/indexer/dashboard (đổi tên
   `root-ca.pem`/`filebeat.pem`/`filebeat.key` cho manager, không đưa
   khóa CA vào indexer/dashboard) và sinh cert tự ký cho syslog-ng
   TLS 6514 nếu chưa có.
3. `init-indexer-users` băm mật khẩu từ biến môi trường, ghi
   `internal_users.yml` (admin + kibanaserver, không tài khoản demo)
   vào volume `indexer-security`.
4. `init-manager-config` chép bổ sung file etc mặc định còn thiếu
   từ cây permanent của image manager vào volume `wazuh-etc` (không
   ghi đè file đã có), cập nhật decoders/rules bake trong image vào
   volume, rồi merge cấu hình VTC-LOG vào `ossec.conf`
   (`logall_json`, nhận syslog TCP 15140 từ syslog-ng, integration
   `custom-telegram`; idempotent).
5. `wazuh.indexer` khởi động, healthy khi `https://127.0.0.1:9200`
   trả lời (lần đầu có thể 2–5 phút).
6. `wazuh.manager` chờ indexer healthy, rồi `wazuh.dashboard` chờ cả
   hai healthy. `syslog-ng` chờ `init-certs`; `snmptrapd`,
   `integrity`, `alert-relay` lên độc lập.

Bốn container init thoát sau khi xong là đúng; Coolify hiển thị
chúng ở trạng thái exited/completed, không phải lỗi.

## Kiểm tra từng container

Trong giao diện Coolify xem log từng service, hoặc SSH vào máy dev
chạy `docker ps` lấy tên container (tiền tố do Coolify đặt) rồi:

- Init: log của 4 container init kết thúc bằng dòng "da ..." và mã
  thoát 0. `init-wazuh-certs` fail thường do không egress được tới
  `packages.wazuh.com`.
- Indexer: `docker exec <indexer> curl -sk -u admin:<mật-khẩu> https://127.0.0.1:9200`
  trả JSON có `cluster_name: wazuh-cluster`. Kiểm tra mật khẩu mặc
  định của Wazuh (`admin`/`SecretPassword`) phải bị từ chối; nếu đăng
  nhập được bằng mật khẩu mặc định nghĩa là `internal_users.yml`
  chưa được nạp đúng đường dẫn, dừng lại kiểm tra trước khi dùng.
- Manager: `docker exec <manager> /var/ossec/bin/wazuh-control status`
  các daemon running; log filebeat nối được indexer (không lỗi TLS/
  401 lặp lại). Kiểm tra `grep -n '15140\|logall_json' /var/ossec/etc/ossec.conf`
  trong container có cấu hình đã merge.
- Dashboard: mở domain đã gắn, đăng nhập `admin` bằng
  `WAZUH_INDEXER_PASSWORD`, thấy trang Wazuh và API manager trạng
  thái kết nối. Chưa gắn domain thì kiểm tra từ máy dev:
  `docker exec <dashboard> curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5601`.
- syslog-ng: `docker exec <syslog-ng> syslog-ng-ctl stats` có bộ đếm
  nguồn `s_network`.
- alert-relay: `docker exec <alert-relay> python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/healthz').read())"`.

## Gửi log giả lập kiểm chứng

Từ một máy trong mạng tới được máy dev (thay `<IP-dev>`), gửi vài
dòng syslog mẫu vào 514. IP nguồn chưa khai trong filter của
syslog-ng sẽ vào nhánh `unknown` (vẫn ghi raw + chuyển Wazuh):

```sh
printf '<134>%s fortigate-test devname=FG100D logdesc="Admin login failed" user=admin srcip=10.0.9.50\n' "$(date '+%b %d %H:%M:%S')" | nc -u -w1 <IP-dev> 514
for i in 1 2 3 4 5 6; do
  printf '<134>%s openvpn-test authentication_failed user=tran.b srcip=198.51.100.23\n' "$(date '+%b %d %H:%M:%S')" | nc -w1 <IP-dev> 514
done
```

Kiểm chứng:

1. Raw: `docker exec <syslog-ng> ls -R /raw` thấy
   `/raw/<năm>/<tháng>/<ngày>/unknown.log` chứa nguyên văn dòng mẫu.
2. Dashboard: Discover chỉ mục `wazuh-archives-*` tìm thấy sự kiện
   mẫu trong vòng 60 giây, trường envelope giữ `source_ip` là IP máy
   gửi; `wazuh-alerts-*` có cảnh báo tương ứng nếu decoder/luật khớp
   mẫu (mẫu giả lập có thể chưa khớp hết, ghi lại để chỉnh decoder).
3. Manifest: chạy tay trong integrity
   `docker exec <integrity> python3 /opt/vtc-log/scripts/manifest.py create --raw /raw --manifest-dir /manifest --date <hôm-nay>`
   rồi `verify` cùng tham số phải PASS.
4. Telegram (nếu đã điền token thử): cảnh báo mức ≥7 tới nhóm thử,
   nội dung chỉ tên luật/mức/thiết bị/thời gian. Chưa điền token thì
   kiểm tra hàng đợi: log alert-relay ghi "chua cau hinh bot" và
   `/healthz` báo `queued` tăng, container không crash.

## Tiêu chí đạt của lát cắt thử

- [ ] 4 container init thoát mã 0; indexer/manager/dashboard/syslog-ng
      healthy; không container nào restart lặp.
- [ ] Đăng nhập dashboard bằng mật khẩu đã đặt; mật khẩu mặc định
      Wazuh bị từ chối.
- [ ] Log giả lập vào 514 ghi được raw theo ngày/nguồn và tìm thấy
      trên dashboard (archives) ≤60 giây, envelope giữ IP nguồn.
- [ ] Manifest tạo + verify PASS trên raw thử.
- [ ] alert-relay không crash khi thiếu token Telegram; có token thử
      thì nhận được tin đã lọc nội dung.
- [ ] Redeploy một lần (Deploy lại trong Coolify) stack lên lại được,
      dữ liệu thử còn nguyên, init chạy lại không nhân đôi cấu hình
      `ossec.conf` và không đổi cert đang dùng.
- [ ] Ghi lại: RAM/CPU thực tế từng container, thời gian indexer
      healthy lần đầu, lỗi decoder/luật với mẫu, digest image đã kéo
      (`docker compose images --digests` hoặc `docker images --digests`).

Chưa đạt các mục trên thì chưa trỏ nguồn log thật vào đo GĐ0 trên máy
này; và dù đạt, máy dev vẫn chỉ là nơi đo/thử, hệ chính thức dựng
trên máy riêng.

## Đổi mật khẩu indexer trên volume đã có dữ liệu

`init-indexer-users` sinh lại `internal_users.yml` từ biến môi trường
mỗi lần deploy, nhưng indexer chỉ nạp file vào chỉ mục bảo mật ở lần
khởi động đầu. Volume đã chạy rồi thì sau khi redeploy phải nạp lại
bằng chứng chỉ admin, nếu không filebeat/dashboard vẫn 401:

```bash
sudo docker exec $(sudo docker ps -qf name=wazuh.indexer) bash -c \
 'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; \
  /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
  -cd /usr/share/wazuh-indexer/config/opensearch-security -icl -nhnv \
  -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
  -cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  -key /usr/share/wazuh-indexer/config/certs/admin-key.pem -h localhost'
```

Kiểm chứng không lộ mật khẩu (kỳ vọng 200):

```bash
sudo docker exec $(sudo docker ps -qf name=wazuh.manager) sh -c \
 'curl -sk -o /dev/null -w "%{http_code}\n" \
  -u admin:$INDEXER_PASSWORD https://wazuh.indexer:9200'
```

## Gỡ sạch dữ liệu thử

1. Trong Coolify: resource VTCLOG → Stop, rồi Delete resource (chọn
   xóa cả volume nếu giao diện hỏi).
2. Kiểm tra volume còn sót trên máy dev:
   `docker volume ls | grep -i vtclog` và xóa tay các volume của
   resource này (`docker volume rm <tên>`) sau khi chắc chắn là dữ
   liệu thử. Tên volume thật có tiền tố Coolify đặt trước tên khai
   trong compose (vd `..._indexer-data`).
3. Xóa domain nội bộ đã gắn và thu hồi token bot Telegram thử nếu đã
   tạo. Mật khẩu thử không dùng lại cho hệ chính thức.
