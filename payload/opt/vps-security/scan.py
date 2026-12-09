import os,json,time,sys,subprocess,shutil,re,stat,fcntl
from pathlib import Path
from respond import ingest
D=Path('/var/lib/vps-security')
def save(n,x):
 p=D/(n+'.tmp'); p.write_text(json.dumps(x,ensure_ascii=False)); os.replace(str(p),str(D/n))
def read(n,default):
 try:return json.loads((D/n).read_text())
 except:return default
mode=sys.argv[1]
lock=open(str(D/'lock'),'w')
try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError:sys.exit(0)
s={'mode':mode,'state':'running','start':int(time.time()),'done':0,'total':0,'findings':[],'errors':[],'phase':'初始化','engines':{}}
def report():save('process-status.json' if mode=='process' else 'status.json',s)
def issue(kind,path,detail,verified_sha=None):
 try:
  item=ingest({'kind':kind,'path':str(path),'detail':detail[:400],'verified_sha':verified_sha})
  if item.get('status')=='excluded':s['excluded']=s.get('excluded',0)+1;return
 except Exception as e:error('威脅處置紀錄失敗：'+str(e))
 if len(s['findings'])<300:s['findings'].append({'kind':kind,'path':str(path),'detail':detail[:400]})
 s['hits']=s.get('hits',0)+1
def error(x):
 if len(s['errors'])<50:s['errors'].append(str(x)[:400])
def run(name,cmd,timeout=900):
 s['phase']=name;report()
 try:
  p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,universal_newlines=True,errors='replace',timeout=timeout)
  (D/(name+'.log')).write_text(p.stdout[-2000000:])
  return p.returncode,p.stdout
 except Exception as e:error(name+': '+str(e));return 99,''
def web():
 roots=['/www/wwwroot','/www/server/panel/vhost','/www/server/nginx/conf']
 files=[]
 for root in roots:
  for base,dirs,names in os.walk(root,followlinks=False):
   dirs[:]=[x for x in dirs if x not in ('.git','node_modules','__pycache__')]
   for n in names:
    if n.lower().endswith(('.php','.js','.html','.htm','.conf','.inc','.phtml','.user.ini')):
     p=os.path.join(base,n)
     if not os.path.islink(p):files.append(p)
 s['total']=len(files);s['phase']='網站特徵掃描';report()
 pattern=re.compile(rb'hasex[.]cfd',re.I)
 shell=re.compile(rb'(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|\$_(?:POST|REQUEST|GET))|(?:system|shell_exec|passthru|exec)\s*\(\s*\$_(?:POST|REQUEST|GET)',re.I)
 for p in files:
  try:
   if os.path.getsize(p)>32*1024*1024: error('略過大型檔案 '+p);continue
   with open(p,'rb') as f:b=f.read()
   if pattern.search(b):issue('IOC',p,'已知未授權網域 hasex.cfd')
   if p.lower().endswith(('.php','.phtml','.inc')) and shell.search(b):issue('可疑',p,'PHP 高風險程式碼特徵，需人工複核')
  except OSError as e:error(e)
  finally:
   s['done']+=1
   if s['done']%100==0:report()
 s['engines']['web']='完成';report()
def malware(roots):
 from malware import scan,dbinfo
 if not dbinfo()['updated']:error('Maldet 病毒庫尚未就緒');s['engines']['maldet']='未完成';return
 s['phase']='Maldet 原生病毒掃描（SHA256、HEX、CSIG、YARA）';report()
 results=[]
 for path in roots:
  s['phase']='Maldet 掃描：'+path;report()
  try:
   r=scan(path);results.append(r)
   for h in r.get('hits',[]):
    typ=h.get('hit_type','');sig=h.get('signature','');p=h.get('file','')
    if typ in ('SHA256','MD5'):issue('病毒特徵命中',p,'Maldet '+typ+': '+sig,h.get('hash') if typ=='SHA256' else None)
    else:issue('可疑',p,'Maldet '+typ+': '+sig)
   report()
  except Exception as e:error(str(e))
 save('maldet-reports.json',results)
 s['engines']['maldet']='部分完成' if s['errors'] else '完成'
 s['engines']['yara']='Maldet 原生規則掃描，詳細以原生報告為準'
def rootkit():
 for name,cmd in [('chkrootkit',['chkrootkit']),('rkhunter',['rkhunter','--check','--sk','--rwo','--nocolors'])]:
  if not shutil.which(name):error(name+' 未安裝');s['engines'][name]='未完成';continue
  rc,out=run(name,cmd,3600)
  for line in out.splitlines():
   if re.search(r'\b(?:INFECTED|WARNING|SUSPICIOUS)\b',line,re.I) and not re.search(r'\b(?:not infected|not suspicious|no warning)\b',line,re.I):issue('可疑',name,line)
  s['engines'][name]='需複核' if rc else '完成'
  if rc>1:error(name+' 代碼 '+str(rc))
def proc():
 for p in Path('/proc').glob('[0-9]*/exe'):
  try:
   v=os.readlink(str(p))
   if v.startswith(('/tmp/','/dev/shm/','/var/tmp/')) or 'memfd:' in v:issue('可疑',p,v)
  except OSError:pass
 s['engines']['process']='完成'
def docker():
 rc,out=run('docker',['docker','ps','--format','{{.Names}} {{.Image}}'],30)
 if rc:error('Docker 清單讀取失敗');return
 for line in out.splitlines():
  name=line.split()[0]
  rc,details=run('docker_'+name,['docker','top',name,'-eo','pid,comm'],30)
  if rc:error('容器程序讀取失敗 '+name)
  for row in details.splitlines():
   if re.search(r'\b(xmrig|kinsing|kdevtmpfsi)\b',row,re.I):issue('可疑',name,row)
 s['engines']['docker']='程序檢查完成，未掃描所有映像層'
try:
 report()
 if mode in ('quick','web','full'):web()
 if mode in ('quick','full','process'):proc()
 if mode in ('rootkit','full'):rootkit()
 if mode in ('docker','full'):docker()
 if mode in ('quick','full','virus'):
  roots=['/www/wwwroot','/tmp','/var/tmp','/dev/shm','/usr/local/bin','/usr/local/sbin','/etc','/root'] if mode=='quick' else ['/www/wwwroot','/www/server/nginx/conf','/etc','/root','/home','/usr/local/bin','/usr/local/sbin','/tmp','/var/tmp','/dev/shm']
  malware([p for p in roots if os.path.exists(p)])
 if mode=='update':
  rc,out=run('update',['/usr/local/sbin/maldet','-u'],3600)
  if not __import__('malware').dbinfo()['updated'] or 'signature set update completed' not in out and 'latest signature set' not in out and 'up to date' not in out and 'up-to-date' not in out:rc=1
  if rc:error('病毒碼更新失敗，請查閱更新紀錄')
  s['engines']['update']='完成' if rc==0 else '未完成'
 s['state']='partial' if s['errors'] else 'completed'
except Exception as e:error(e);s['state']='partial'
finally:
 s['end']=int(time.time());s['phase']='結束';report()
 if mode!='process' or s.get('hits') or s['errors']:
  h=read('history.json',[]);h.append(s);save('history.json',h[-60:])
