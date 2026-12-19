# alert-relay: container DUY NHẤT được egress HTTPS tới api.telegram.org
# (chặn bằng luật FortiGate theo FQDN). ALPINE_VERSION lấy từ .env.
ARG ALPINE_VERSION
FROM alpine:${ALPINE_VERSION}
RUN apk add --no-cache python3
COPY relay.py /usr/local/bin/relay.py
CMD ["python3", "/usr/local/bin/relay.py"]
