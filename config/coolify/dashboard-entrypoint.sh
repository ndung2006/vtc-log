#!/bin/sh
# Dong bo mat khau API trong wazuh.yml (volume dashboard-data) tu
# bien moi truong API_PASSWORD truoc khi chay entrypoint goc.
# Entrypoint goc chi sinh wazuh.yml khi file chua co, nen doi
# WAZUH_API_PASSWORD trong Coolify + redeploy van giu mat khau cu
# trong volume va dashboard bao API Offline (vấp 21/12/2026).
set -eu
WAZUH_YML=/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
if [ -f "$WAZUH_YML" ] && [ -n "${API_PASSWORD:-}" ]; then
    API_PASSWORD="$API_PASSWORD" awk '
        /^      password:/ && !done {
            pw = ENVIRON["API_PASSWORD"]
            gsub(/'\''/, "'\'''\''", pw)
            print "      password: '\''" pw "'\''"
            done = 1
            next
        }
        { print }
    ' "$WAZUH_YML" > "$WAZUH_YML.tmp"
    mv "$WAZUH_YML.tmp" "$WAZUH_YML"
    echo "[vtc-log] da dong bo mat khau API dashboard tu env"
fi
exec /entrypoint.sh "$@"
