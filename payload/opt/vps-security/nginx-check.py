import os,sys,time,subprocess,json,hashlib,re,fcntl
from pathlib import Path
D=Path('/var/lib/vps-security')
B=Path('/opt/vps-security/nginx')
sys.path.insert(0,'/opt/vps-security')
def save(name,x):
 p=D/(name+'.tmp');p.write_text(json.dumps(x,ensure_ascii=False));os.chmod(p,0o600);os.replace(str(p),str(D/name))
def read(name,default):
 try:return json.loads((D/name).read_text())
 except:return default
def run(a):
 try:
  p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True,timeout=25)
  return p.returncode,p.stdout,p.stderr
 except Exception as e:return 99,'',str(e)
chains=[('early','raw','PREROUTING','EARLY_WEB_GUARD'),('web','filter','INPUT','WEB_FLOOD_GUARD'),('panel','filter','INPUT','PANEL_ACCESS_GUARD')]
def inspect():
 data={}
 for k,table,parent,chain in chains:
  rc,out,err=run(['/usr/sbin/iptables','-w','5','-t',table,'-L',chain,'-n','-v','-x'])
  pr,pout,pe=run(['/usr/sbin/iptables','-w','5','-t',table,'-S',parent])
  active=rc==0 and pr==0 and any(x.endswith('-j '+chain) for x in pout.splitlines())
  drop=ret=0;details=[]
  for l in out.splitlines():
   a=l.split()
   if len(a)>2 and a[0].isdigit() and a[1].isdigit():
    if a[2]=='DROP':drop+=int(a[0])
    if a[2]=='RETURN':ret+=int(a[0])
    if a[2]=='DROP':details.append({'packets':int(a[0]),'bytes':int(a[1]),'rule':' '.join(a[2:])})
  data[k]={'active':active,'drop':drop,'return':ret,'rules':details,'chain':chain}
 return data
with open(str(D/'nginx.lock'),'a') as lock:
 fcntl.flock(lock,fcntl.LOCK_EX)
 prev=read('nginx-status.json',{})
 status={'time':int(time.time()),'issues':[],'repairs':[]}
 def issue(kind,path,detail):
  status['issues'].append({'kind':kind,'path':path,'detail':detail})
  # avoid waiting on response lock held by long malware recheck
 before=inspect()
 if not all(x['active'] for x in before.values()):
  rc,o,e=run([str(B/'guard.sh')])
  status['repairs'].append('防火牆規則缺失，重新套用原有規則' if rc==0 else '防火牆規則恢復失敗')
 status['chains']=inspect()
 for k,x in status['chains'].items():
  if not x['active']:issue('可疑',x['chain'],'Nginx 防護規則未掛載')
  # compare live chain definitions with preserved baseline, excluding counters
  table=next(t for n,t,p,c in chains if n==k)
  rc,o,e=run(['/usr/sbin/iptables','-w','5','-t',table,'-S',x['chain']])
  ref=B/(k+'.rules')
  if rc==0 and ref.exists() and o.strip()!=ref.read_text().strip():issue('可疑',x['chain'],'防火牆鏈規則與原始基準不同，需複核')
 rc,o,e=run(['/www/server/nginx/sbin/nginx','-T'])
 status['syntax_ok']=rc==0
 status['warnings']=[x[:300] for x in e.splitlines() if '[warn]' in x][:10]
 if rc:issue('可疑','Nginx','設定語法檢查失敗')
 current=None;matches=[]
 for line in o.splitlines():
  m=re.match(r'^# configuration file (.*):$',line)
  if m:current=m.group(1)
  if 'hasex.cfd' in line.lower():matches.append(current or 'Nginx')
 for p in sorted(set(matches)):issue('IOC',p,'Nginx 已知未授權網域 hasex.cfd')
 status['ioc_count']=len(matches)
 status['baseline_count']=0;status['changed']=[]
 for line in (B/'nginx-sha256').read_text().splitlines():
  h,_,name=line.partition('  ')
  if not name:continue
  status['baseline_count']+=1
  try:
   if hashlib.sha256(Path(name).read_bytes()).hexdigest()!=h:status['changed'].append(name)
  except OSError:status['changed'].append(name)
 for p in status['changed']:issue('可疑',p,'Nginx 設定完整性基準不符')
 # Detect new loaded configuration files outside the old approved list, report without auto-approving.
 approved={l.partition('  ')[2] for l in (B/'nginx-sha256').read_text().splitlines()}
 loaded=set(re.findall(r'^# configuration file (.*):$',o,re.M))
 status['new_configs']=sorted(p for p in loaded-approved if p.endswith('.conf'))

 status['site_checks']={'origin':bool(re.search(r'if\s*\(\s*\$ax_origin_allowed\s*=\s*0\s*\)\s*\{\s*return 444',o)), 'upload': any(x.endswith('/00-upload-execution-guard.conf') for x in loaded),'panel_limit':bool(re.search(r'limit_req\s+zone=baota_app_req',o))}
 history=read('nginx-history.json',[])
 history.append({'time':status['time'],'drop':{k:v['drop'] for k,v in status['chains'].items()},'delta':{k:max(0,v['drop']-prev.get('chains',{}).get(k,{}).get('drop',v['drop'])) for k,v in status['chains'].items()}})
 save('nginx-history.json',history[-288:]);save('nginx-status.json',status)
 print(json.dumps(status,ensure_ascii=False))
