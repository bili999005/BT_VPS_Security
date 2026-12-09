#!/bin/bash
set -euo pipefail
umask 077
OUT=/root/vps-security-recovery
mkdir -p "$OUT"
tmp=$(mktemp -d "$OUT/.build.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/payload/opt/vps-security/nginx" "$tmp/payload/www/server/panel/plugin/vps_security" "$tmp/payload/etc/systemd/system" "$tmp/payload/usr/local/sbin"
cp /opt/vps-security/{manage,respond,scan,malware,db-status,nginx-check,updater}.py "$tmp/payload/opt/vps-security/"
cp /opt/vps-security/update-public.pem "$tmp/payload/opt/vps-security/"
cp /opt/vps-security/nginx/{guard,web-flood,early-web,panel-port}.sh "$tmp/payload/opt/vps-security/nginx/"
cp /www/server/panel/plugin/vps_security/{info.json,index.html,vps_security_main.py,icon.svg,icon.png,uninstall.sh} "$tmp/payload/www/server/panel/plugin/vps_security/"
cp /etc/systemd/system/vps-security-*.service /etc/systemd/system/vps-security-*.timer "$tmp/payload/etc/systemd/system/"
cp -r /etc/systemd/system/vps-security-scan.service.d "$tmp/payload/etc/systemd/system/"
cp /usr/local/sbin/vps-security-start "$tmp/payload/usr/local/sbin/"
cat > "$tmp/install.sh" <<'INSTALL'
#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo '請使用 ROOT'; exit 1; }
[ -d /www/server/panel/plugin ] && [ -x /www/server/panel/pyenv/bin/python ] || { echo '請先安裝寶塔 Linux 面板'; exit 1; }
command -v apt-get >/dev/null || { echo '僅支援 Debian/Ubuntu 類系統'; exit 1; }
[ ! -e /opt/vps-security/scan.py ] || { echo '已存在外掛；此包僅供乾淨主機安裝，勿覆蓋正式安裝'; exit 1; }
sha256sum -c SHA256SUMS
apt-get install -y --no-install-recommends python3 yara rkhunter chkrootkit curl ca-certificates iptables openssl
[ ! -e /usr/local/sbin/maldet ] || { echo '既有 Maldet，請先人工檢查版本及設定'; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --max-time 120 https://codeload.github.com/rfxn/linux-malware-detect/tar.gz/refs/tags/v2.0.1 -o "$work/maldet.tar.gz"
echo "f60171c6b095aaacd0a509199d417abf5bf768ec941b94e000e3b12439565192  $work/maldet.tar.gz" | sha256sum -c -
tar -xzf "$work/maldet.tar.gz" -C "$work"
cd "$work/linux-malware-detect-2.0.1"
sed -i -E 's/^scan_clamscan=.*/scan_clamscan="0"/;s/^scan_yara=.*/scan_yara="1"/;s/^scan_yara_scope=.*/scan_yara_scope="all"/;s/^scan_ignore_root=.*/scan_ignore_root="0"/;s/^scan_workers=.*/scan_workers="1"/;s/^autoupdate_version=.*/autoupdate_version="0"/;s/^cron_daily_scan=.*/cron_daily_scan="0"/;s/^sigup_interval=.*/sigup_interval="0"/' files/conf.maldet
bash install.sh
rm -f /etc/cron.daily/maldet /etc/cron.weekly/maldet-watchdog /etc/cron.d/maldet_pub /etc/cron.d/maldet-sigup
test -s /usr/local/maldetect/sigs/maldet.sigs.ver
cd "$OLDPWD"
cp -a payload/. /
install -d -m 700 /var/lib/vps-security /var/lib/vps-security/quarantine /opt/vps-security
chmod 700 /opt/vps-security/nginx/*.sh /usr/local/sbin/vps-security-start
chmod 755 /www/server/panel/plugin/vps_security
chmod 644 /www/server/panel/plugin/vps_security/{index.html,info.json,icon.png,icon.svg}
for e in png svg; do install -m 644 "/www/server/panel/plugin/vps_security/icon.$e" "/www/server/panel/BTPanel/static/img/soft_ico/ico-vps_security.$e"; done
python3 - <<'PY'
import json,os
p='/www/server/panel/config/index.json'
try:d=json.load(open(p))
except FileNotFoundError:d=[]
if 'vps_security' not in d and len(d)<12:
 d.insert(0,'vps_security');q=p+'.vps.tmp'
 with open(q,'w') as f:json.dump(d,f)
 os.chmod(q,0o600);os.replace(q,p)
PY
python3 /opt/vps-security/db-status.py
python3 -m py_compile /opt/vps-security/*.py
systemctl daemon-reload
systemctl enable --now vps-security-{db,web,rootkit,full,docker,process,plugin-update}.timer
echo '防毒安裝完成；Nginx 網路規則因主機 IP/網卡可能不同，尚未啟用。請閱讀 README.txt。'
echo '寶塔首頁重新整理。若首頁已滿，需從軟體商店的第三方外掛入口管理。'
INSTALL
# fix installer working dir independently of OLDPWD
sed -i 's|cd "$(dirname "$0")"|cd "$(dirname "$0")"; PACKAGE="$PWD"|; s|cd "$OLDPWD"|cd "$PACKAGE"|' "$tmp/install.sh"
cat > "$tmp/enable-nginx.sh" <<'ENABLE'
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
ENABLE
cat > "$tmp/README.txt" <<'README'
VPS 智慧安全防護 V1.4.0 重裝救援包
1. Ubuntu/Debian + 寶塔 Linux 面板（原環境 13.2.0）安裝後，以 ROOT 解壓，bash install.sh。
2. 安裝腳本重新下載固定版本 Maldet 2.0.1 並核對 SHA256，取得最新官方病毒庫；需要網路。
3. Nginx / IPv4 連線防護：先確認乾淨的 Nginx 設定、管理埠及 Cloudflare 網段仍適用，且有主機控制台救援能力，再執行 bash enable-nginx.sh 實際網卡 實際IPv4 APPROVE-CLEAN-NGINX。
4. 不會自動套用舊主機 IP、防火牆基準或舊 Nginx 網站設定；AX 來源限制、上傳禁止執行、寶塔反向代理規則需從可信網站設定重新部署。
5. 本包為程式與排程復原，不含網站、資料庫、密碼、SSH 金鑰、隔離病毒檔或舊主機威脅紀錄。既有網站資料需要獨立備份。
6. 首頁快捷入口最多 12 項，第三方外掛分類依寶塔版本而異。安裝不覆寫寶塔核心程式。
7. 不要在疑似遭 root 入侵的主機直接把本包當成可信系統映像；先驗證離線備份與重新安裝 OS。
README
chmod 700 "$tmp/install.sh" "$tmp/enable-nginx.sh"
# include builder for future upgrades and authenticated export
cp /opt/vps-security/make-recovery.sh "$tmp/payload/opt/vps-security/"
(cd "$tmp"; find payload install.sh enable-nginx.sh README.txt -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
file="$OUT/VPS_Security_v1.4.0_recovery.tar.gz"
tar -C "$tmp" -czf "$file.tmp" .
mv "$file.tmp" "$file"
sha256sum "$file" > "$file.sha256"
python3 - "$file" <<'PY'
import sys,json,hashlib,time,os
from pathlib import Path
f=Path(sys.argv[1]);p=Path('/var/lib/vps-security/backup-info.json')
d={'path':str(f),'version':'1.4.0','sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'bytes':f.stat().st_size,'created':int(time.time())}
p.write_text(json.dumps(d));os.chmod(p,0o600);print(d)
PY
