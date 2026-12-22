# Container toàn vẹn (K7): cron hằng ngày đóng gói archives agent + manifest.
# ALPINE_VERSION lấy từ .env, kiểm chứng tag thật trước khi deploy.
ARG ALPINE_VERSION
FROM alpine:${ALPINE_VERSION}
RUN apk add --no-cache python3 tzdata net-snmp-tools
COPY crontab /etc/crontabs/root
COPY run-daily.sh /usr/local/bin/run-daily.sh
RUN chmod +x /usr/local/bin/run-daily.sh
CMD ["crond", "-f", "-l", "2"]
