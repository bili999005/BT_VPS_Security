#!/bin/bash
set -euo pipefail
IPT=/usr/sbin/iptables
C=EARLY_WEB_GUARD
if ! "$IPT" -w -t raw -S "$C" >/dev/null 2>&1; then
 "$IPT" -w -t raw -N "$C"
 trap '"$IPT" -w -t raw -F "$C"; "$IPT" -w -t raw -X "$C"' ERR
 "$IPT" -w -t raw -A "$C" -s 173.245.48.0/20 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 103.21.244.0/22 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 103.22.200.0/22 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 103.31.4.0/22 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 141.101.64.0/18 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 108.162.192.0/18 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 190.93.240.0/20 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 188.114.96.0/20 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 197.234.240.0/22 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 198.41.128.0/17 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 162.158.0.0/15 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 104.16.0.0/13 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 104.24.0.0/14 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 172.64.0.0/13 -j RETURN
 "$IPT" -w -t raw -A "$C" -s 131.0.72.0/22 -j RETURN
 "$IPT" -w -t raw -A "$C" -m hashlimit --hashlimit-above 8/sec --hashlimit-burst 20 --hashlimit-mode srcip --hashlimit-name early_web_ip --hashlimit-htable-expire 30000 -j DROP
 "$IPT" -w -t raw -A "$C" -m limit --limit 50/sec --limit-burst 120 -j RETURN
 "$IPT" -w -t raw -A "$C" -j DROP
 trap - ERR
fi
if ! "$IPT" -w -t raw -C PREROUTING -i REPLACE_IFACE -d 192.0.2.1 -p tcp -m multiport --dports 80,443 --syn -j "$C" 2>/dev/null; then
 "$IPT" -w -t raw -I PREROUTING 1 -i REPLACE_IFACE -d 192.0.2.1 -p tcp -m multiport --dports 80,443 --syn -j "$C"
fi
