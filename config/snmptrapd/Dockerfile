# snmptrapd tự build từ net-snmp (không có image chính thức phù hợp).
# ALPINE_VERSION lấy từ .env, kiểm chứng tag thật trước khi deploy.
ARG ALPINE_VERSION
FROM alpine:${ALPINE_VERSION}
RUN apk add --no-cache net-snmp net-snmp-mibs python3
COPY trap-handler.py /usr/local/bin/trap-handler.py
RUN chmod +x /usr/local/bin/trap-handler.py
# Cau hinh bake vao image: ban Coolify khong bind-mount file don le
# duoc; compose chinh thuc/gd0 mount de len van chay binh thuong.
COPY snmptrapd.conf /etc/snmp/snmptrapd.conf
COPY mibs/harmonic-mibs/ /usr/share/snmp/mibs/harmonic/
ENV MIBDIRS=/usr/share/snmp/mibs:/usr/share/snmp/mibs/harmonic MIBS=+ALL
EXPOSE 162/udp
# -f foreground, -Lo log ra stdout, -C không đọc config mặc định ngoài file gắn vào
CMD ["snmptrapd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmptrapd.conf", "udp:162"]
