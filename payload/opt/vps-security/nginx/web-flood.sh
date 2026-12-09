#!/bin/bash
set -euo pipefail
IPT=/usr/sbin/iptables
CHAIN=WEB_FLOOD_GUARD
if ! "$IPT" -w -S "$CHAIN" >/dev/null 2>&1; then
  "$IPT" -w -N "$CHAIN"
  trap '"$IPT" -w -F "$CHAIN"; "$IPT" -w -X "$CHAIN"' ERR
  "$IPT" -w -A WEB_FLOOD_GUARD -s 173.245.48.0/20 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 103.21.244.0/22 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 103.22.200.0/22 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 103.31.4.0/22 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 141.101.64.0/18 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 108.162.192.0/18 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 190.93.240.0/20 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 188.114.96.0/20 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 197.234.240.0/22 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 198.41.128.0/17 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 162.158.0.0/15 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 104.16.0.0/13 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 104.24.0.0/14 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 172.64.0.0/13 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -s 131.0.72.0/22 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -m hashlimit --hashlimit-above 6/sec --hashlimit-burst 16 --hashlimit-mode srcip --hashlimit-name web_direct_ip --hashlimit-htable-expire 30000 -j DROP
  "$IPT" -w -A WEB_FLOOD_GUARD -m connlimit --connlimit-above 24 --connlimit-mask 32 --connlimit-saddr -j DROP
  "$IPT" -w -A WEB_FLOOD_GUARD -m limit --limit 40/sec --limit-burst 100 -j RETURN
  "$IPT" -w -A WEB_FLOOD_GUARD -j DROP
  trap - ERR
fi
if ! "$IPT" -w -C INPUT -i REPLACE_IFACE -p tcp -m multiport --dports 80,443 --syn -j "$CHAIN" 2>/dev/null; then
  "$IPT" -w -I INPUT 1 -i REPLACE_IFACE -p tcp -m multiport --dports 80,443 --syn -j "$CHAIN"
fi
