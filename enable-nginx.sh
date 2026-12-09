#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 1
[ "$#" = 3 ] && [ "$3" = 'APPROVE-CLEAN-NGINX' ] || { echo '用法: bash enable-nginx.sh <實際網卡> <實際IPv4> APPROVE-CLEAN-NGINX'; exit 1; }
iface="$1"; addr="$2"
python3 - "$iface" "$addr" <<'PY'
import ipaddress,re,sys
assert re.fullmatch('[A-Za-z0-9_.:-]{1,15}',sys.argv[1])
assert ipaddress.ip_address(sys.argv[2]).version==4
PY
ip link show "$iface" >/dev/null
ip -4 addr show dev "$iface" | grep -F " $addr/" >/dev/null
[ -x /www/server/nginx/sbin/nginx ] || exit 1
[ ! -e /opt/vps-security/nginx/nginx-sha256 ] || { echo '已有基準，不可覆蓋'; exit 1; }
python3 - "$iface" "$addr" <<'PY'
import pathlib,sys,subprocess,re,hashlib
b=pathlib.Path('/opt/vps-security/nginx')
p=subprocess.run(['/www/server/nginx/sbin/nginx','-T'],capture_output=True,text=True,check=True)
assert 'hasex.cfd' not in p.stdout.lower()
paths=sorted(set(re.findall(r'^# configuration file (.*):$',p.stdout,re.M)))
assert paths
for f in paths: assert pathlib.Path(f).is_file()
for f in b.glob('*.sh'):
 s=f.read_text().replace('REPLACE_IFACE',sys.argv[1]).replace('192.0.2.1',sys.argv[2]);f.write_text(s)
(b/'nginx-sha256').write_text(''.join(hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest()+'  '+f+'\n' for f in paths))
PY
systemctl enable --now vps-security-nginx-guard.service
iptables -w -t raw -S EARLY_WEB_GUARD > /opt/vps-security/nginx/early.rules
iptables -w -S WEB_FLOOD_GUARD > /opt/vps-security/nginx/web.rules
iptables -w -S PANEL_ACCESS_GUARD > /opt/vps-security/nginx/panel.rules
systemctl enable --now vps-security-nginx.timer
systemctl start vps-security-nginx.service
