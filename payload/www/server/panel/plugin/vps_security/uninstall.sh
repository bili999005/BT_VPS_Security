#!/bin/bash
set -e
systemctl disable --now vps-security-plugin-update.timer || true
for mode in check apply auto; do systemctl stop "vps-security-plugin-update@$mode.service" || true; done
rm -f /etc/systemd/system/vps-security-plugin-update.timer /etc/systemd/system/vps-security-plugin-update@.service
# The integrated Nginx protection stays enabled after UI uninstall to avoid weakening the host.
# Network rules must be explicitly migrated or disabled separately.
for m in web rootkit full docker process db; do systemctl disable --now "vps-security-$m.timer" || true; done
systemctl stop vps-security-scan.service || true
for m in web rootkit full docker process db; do rm -f "/etc/systemd/system/vps-security-$m.timer" "/etc/systemd/system/vps-security-$m.service"; done
rm -f /etc/systemd/system/vps-security-scan.service /usr/local/sbin/vps-security-start
systemctl daemon-reload
python3 - <<'PY'
import json,os
p='/www/server/panel/config/index.json'
d=json.load(open(p));d=[x for x in d if x!='vps_security']
with open(p+'.vps.tmp','w') as f:json.dump(d,f)
os.chmod(p+'.vps.tmp',0o600);os.replace(p+'.vps.tmp',p)
PY
rm -f /www/server/panel/BTPanel/static/img/soft_ico/ico-vps_security.png /www/server/panel/BTPanel/static/img/soft_ico/ico-vps_security.svg
# Retain historical evidence and shared antivirus packages.
