#!/bin/bash
set -euo pipefail
cd /opt/vps-security/nginx
if grep -qE "REPLACE_IFACE|192[.]0[.]2[.]1" early-web.sh web-flood.sh panel-port.sh; then echo "請先設定實際網卡與 IPv4"; exit 1; fi
./web-flood.sh
./early-web.sh
./panel-port.sh
