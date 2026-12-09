#!/bin/bash
set -euo pipefail
I=/usr/sbin/iptables
C=PANEL_ACCESS_GUARD
if ! "$I" -w -S "$C" >/dev/null 2>&1; then
 "$I" -w -N "$C"
 trap '"$I" -w -F "$C"; "$I" -w -X "$C"' ERR
 "$I" -w -A "$C" -m hashlimit --hashlimit-above 4/sec --hashlimit-burst 16 --hashlimit-mode srcip --hashlimit-name panel_src --hashlimit-htable-expire 60000 -j DROP
 "$I" -w -A "$C" -m connlimit --connlimit-above 20 --connlimit-mask 32 -j DROP
 "$I" -w -A "$C" -j RETURN
 trap - ERR
fi
if ! "$I" -w -C INPUT -i REPLACE_IFACE -p tcp -m multiport --dports 888,8888 --syn -j "$C" 2>/dev/null; then
 "$I" -w -I INPUT 1 -i REPLACE_IFACE -p tcp -m multiport --dports 888,8888 --syn -j "$C"
fi
