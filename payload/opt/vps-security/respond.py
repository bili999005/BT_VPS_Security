import os,sys,json,time,hashlib,stat,uuid,fcntl
from pathlib import Path
D=Path('/var/lib/vps-security'); Q=D/'quarantine';Q.mkdir(mode=0o700,exist_ok=True)
def read(p,default):
 try:return json.loads(p.read_text())
 except:return default
def save(p,data):
 tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(data,ensure_ascii=False));os.chmod(tmp,0o600);os.replace(str(tmp),str(p))
def config():return read(D/'response-config.json',{'auto':True})
def record():
 return read(D/'incidents.json',{})
def digest(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def eligible(p):
 # automatic move only expendable temporary files, never live applications, databases or system executables
 return any(str(p).startswith(x+'/') for x in ('/tmp','/var/tmp','/dev/shm')) and not str(p).startswith('/tmp/.')
def ingest(f):
 with open(str(D/'response.lock'),'a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  rows=record();path=f['path'];kind=f['kind'];p=Path(path)
  key=hashlib.sha256((kind+'\0'+path+'\0'+f['detail']).encode()).hexdigest()[:24]
  item=rows.get(key,{'id':key,'first':int(time.time()),'status':'review'})
  from manage import snapshot
  observed=snapshot(path)
  if item.get('status')=='quarantined' and observed:
   key=hashlib.sha256((key+'\0'+observed+'\0'+str(item.get('acted',item.get('last',0)))).encode()).hexdigest()[:24]
   item=rows.get(key,{'id':key,'first':int(time.time()),'status':'review'})
  if item.get('status')=='excluded' and observed and observed==item.get('excluded_sha'):
   item['last']=int(time.time());rows[key]=item;save(D/'incidents.json',rows);return item
  if item.get('status') in ('excluded','deleted','restored','quarantined') and observed and (item.get('status') in ('deleted','quarantined') or observed!=item.get('observed_sha')):
   item['status']='review';item.pop('excluded_sha',None)
  if observed:item['observed_sha']=observed
  item.update(f);item['last']=int(time.time());item['severity']='high' if kind in ('IOC','病毒特徵命中') else 'warning'
  if item['status'] not in ('quarantined','restored','deleted','pending'):
   item['status']='review';item['action']='等待人工複核'
   if kind=='病毒特徵命中':
    item['action']='正式檔案保留，等待安全處置'
    if config().get('auto') and eligible(p) and not f['detail'].lower().startswith('heuristics.'):
     try:
      from malware import verify
      detail=f['detail']
      if not detail.startswith(('Maldet SHA256: ','Maldet MD5: ')):raise ValueError('非原生雜湊命中')
      if not verify(p,detail.split(': ',1)[1]):raise ValueError('複掃未確認病毒')
      if snapshot(path)!=item.get('observed_sha'):raise ValueError('複掃後檔案變更')
      from manage import perform
      rows[key]=item
      perform(rows,key,'quarantine')
      item['action']='自動隔離完成'
     except Exception as e:item['action']='隔離未執行：'+str(e)
   elif kind=='IOC':item['action']='已知惡意指標，優先人工修復'
  rows[key]=item;save(D/'incidents.json',rows)
  return item
def restore(key):
 with open(str(D/'response.lock'),'a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  rows=record();item=rows[key];p=Path(item['path']);q=Q/key
  if item['status']!='quarantined' or not eligible(p) or p.exists() or p.is_symlink() or p.parent.resolve()!=p.parent or digest(q)!=item['sha256']:raise ValueError('還原條件不符')
  os.chown(q,item['uid'],item['gid']);os.chmod(q,item['mode']);os.rename(str(q),str(p))
  item.update({'status':'restored','action':'管理員已還原','last':int(time.time())});save(D/'incidents.json',rows)
if __name__=='__main__':
 if sys.argv[1]=='restore':restore(sys.argv[2])
 elif sys.argv[1]=='config':
  with open(str(D/'response.lock'),'a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX);save(D/'response-config.json',{'auto':sys.argv[2]=='1'})
 elif sys.argv[1]=='import':
  for s in read(D/'history.json',[]):
   for f in s.get('findings',[]):
    if 'not infected' not in f['detail'].lower():ingest(f)
