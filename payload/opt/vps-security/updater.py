#!/usr/bin/env python3
"""Signed, versioned application updates. No remote shell or host configuration replacement."""
import os,sys,json,hashlib,subprocess,urllib.request,urllib.parse,tempfile,fcntl,time,re,shutil,stat
from pathlib import Path
BASE='https://raw.githubusercontent.com/bili999005/BT_VPS_Security/main/'
ROOT=Path('/opt/vps-security')
D=Path('/var/lib/vps-security')
P=Path('/www/server/panel/plugin/vps_security')
PUB=ROOT/'update-public.pem'
FILES={
 'payload/www/server/panel/plugin/vps_security/index.html':P/'index.html',
 'payload/www/server/panel/plugin/vps_security/info.json':P/'info.json',
 'payload/www/server/panel/plugin/vps_security/vps_security_main.py':P/'vps_security_main.py',
 'payload/opt/vps-security/scan.py':ROOT/'scan.py',
 'payload/opt/vps-security/manage.py':ROOT/'manage.py',
 'payload/opt/vps-security/respond.py':ROOT/'respond.py',
 'payload/opt/vps-security/malware.py':ROOT/'malware.py',
 'payload/opt/vps-security/db-status.py':ROOT/'db-status.py',
}
REQUIRED=set(list(FILES)[:3])
def read(p,default):
 try:return json.loads(p.read_text())
 except Exception:return default
def atomic(p,data,mode=0o600):
 fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'.',dir=str(p.parent))
 try:
  with os.fdopen(fd,'wb') as f:
   f.write(data);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
  os.replace(tmp,str(p))
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def save(p,obj):atomic(p,json.dumps(obj,ensure_ascii=False).encode())
def version(s):
 if not isinstance(s,str) or not re.fullmatch(r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}',s):raise ValueError('版本格式錯誤')
 return tuple(map(int,s.split('.')))
def installed():return json.loads((P/'info.json').read_text())['versions']
def fetch(path,limit):
 req=urllib.request.Request(BASE+path,headers={'User-Agent':'BT_VPS_Security signed updater','Cache-Control':'no-cache'})
 with urllib.request.urlopen(req,timeout=20) as r:
  u=urllib.parse.urlsplit(r.geturl())
  if u.scheme!='https' or u.hostname!='raw.githubusercontent.com':raise ValueError('更新來源不符')
  b=r.read(limit+1)
  if len(b)>limit:raise ValueError('更新檔超過大小限制')
  return b
def signature(raw,sig,work):
 a=work/'manifest.json';b=work/'manifest.sig';a.write_bytes(raw);b.write_bytes(sig)
 p=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',str(PUB),'-signature',str(b),str(a)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
 if p.returncode:raise ValueError('發行簽章驗證失敗，未安裝任何檔案')
def validate(raw):
 m=json.loads(raw)
 if m.get('schema')!=1:raise ValueError('不支援的更新格式')
 version(m['version'])
 files=m['files']
 if not isinstance(files,dict) or not REQUIRED.issubset(files) or not set(files).issubset(FILES):raise ValueError('更新檔案不在允許清單')
 for k,v in files.items():
  if not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v):raise ValueError('SHA256 格式錯誤')
 return m
def stage(m):
 result={}
 for name,sha in m['files'].items():
  b=fetch(name,2*1024*1024)
  if hashlib.sha256(b).hexdigest()!=sha:raise ValueError('SHA256 不符：'+name)
  if name.endswith('.py'):compile(b,name,'exec')
  if name.endswith('info.json'):
   info=json.loads(b)
   if info.get('versions')!=m['version'] or info.get('name')!='vps_security':raise ValueError('外掛版本資訊不一致')
  if name.endswith('index.html') and b'vpsc-refresh' not in b:raise ValueError('介面結構檢查失敗')
  result[name]=b
 return result
def apply(m,data,current):
 # UI/API-only updates are independent of the scanner. Core changes wait for scan lock.
 core=any(FILES[n].parent==ROOT for n in data)
 locks=[]
 try:
  if core:
   for name in ('start.lock','lock','response.lock'):
    f=open(D/name,'a');locks.append(f)
    try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:raise RuntimeError('掃描或威脅處理中，本次延後更新')
   state=subprocess.run(['systemctl','is-active','vps-security-scan.service'],stdout=subprocess.PIPE,universal_newlines=True,timeout=5).stdout.strip()
   if state in ('active','activating','deactivating','reloading'):raise RuntimeError('掃描中，本次延後更新')
  backup=D/'update-previous'
  backup.mkdir(mode=0o700,exist_ok=True)
  old={}
  for name in data:
   p=FILES[name]
   if p.is_symlink() or not p.is_file() or p.parent.resolve()!=p.parent:raise ValueError('安裝位置不符合安全條件')
   old[name]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode))
  with tempfile.TemporaryDirectory(dir=str(D),prefix='update-backup-') as tmp:
   t=Path(tmp)
   for name,(b,mode) in old.items():atomic(t/FILES[name].name,b,0o600)
   save(t/'meta.json',{'version':current,'files':list(old),'time':int(time.time())})
   for p in t.iterdir():os.replace(str(p),str(backup/p.name))
  changed=[]
  try:
   # Publish info.json last so the reported version only changes after code is present.
   for name in sorted(data,key=lambda n:n.endswith('info.json')):
    atomic(FILES[name],data[name],old[name][1]);changed.append(name)
   if installed()!=m['version']:raise ValueError('安裝後版本驗證失敗')
   for n,b in data.items():
    if FILES[n].read_bytes()!=b:raise ValueError('安裝後檔案驗證失敗')
  except Exception:
   for n in reversed(changed):atomic(FILES[n],old[n][0],old[n][1])
   raise
 finally:
  for f in locks:f.close()
def main():
 action=sys.argv[1] if len(sys.argv)>1 else 'auto'
 if action not in ('check','apply','auto'):raise ValueError('不支援操作')
 with open(D/'update.lock','a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return
  current=installed();st=read(D/'plugin-update.json',{})
  st.update({'installed':current,'state':'checking','message':'檢查已簽章版本','checked':int(time.time())})
  save(D/'plugin-update.json',st)
  try:
   with tempfile.TemporaryDirectory(dir=str(D),prefix='plugin-update-') as tmp:
    raw=fetch('release/manifest.json',65536);sig=fetch('release/manifest.sig',8192)
    signature(raw,sig,Path(tmp));m=validate(raw)
    latest=m['version'];st.update(latest=latest,signature_ok=True)
    if version(latest)<version(current):raise ValueError('拒絕降版更新')
    if version(latest)==version(current):
     st.update(state='current',message='目前已是最新版本')
    elif action=='check' or (action=='auto' and not read(D/'plugin-update-config.json',{'auto':True}).get('auto')):
     st.update(state='available',message='有新版本可更新')
    else:
     data=stage(m);apply(m,data,current)
     st.update(installed=latest,state='updated',message='更新成功，請重新開啟外掛',updated=int(time.time()))
  except Exception as e:
   st.update(state='error',message=str(e),signature_ok=False)
   save(D/'plugin-update.json',st);raise
  save(D/'plugin-update.json',st);print(st['message'])
if __name__=='__main__':
 try:main()
 except Exception as e:print(str(e),file=sys.stderr);sys.exit(1)
