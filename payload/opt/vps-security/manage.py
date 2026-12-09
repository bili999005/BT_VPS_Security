import os,sys,time,json,stat,hashlib,fcntl,re,contextlib
from pathlib import Path
import respond
D=respond.D;Q=respond.Q
ROOTS=('/www/wwwroot/','/tmp/','/var/tmp/','/dev/shm/')
def allowed(p):
 return p.is_absolute() and any(str(p).startswith(r) for r in ROOTS) and '..' not in p.parts and p.name not in ('.user.ini','.htaccess','config.php','wp-config.php') and not any(x.startswith('.') for x in p.parts[1:])
@contextlib.contextmanager
def locked():
 with open(str(D/'response.lock'),'a') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
@contextlib.contextmanager
def parent(p):
 fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
 try:
  for part in p.parts[1:-1]:
   n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=n
  yield fd,p.name
 finally:os.close(fd)
def filehash(fd):
 os.lseek(fd,0,0);h=hashlib.sha256()
 while True:
  b=os.read(fd,1048576)
  if not b:break
  h.update(b)
 return h.hexdigest()
@contextlib.contextmanager
def checked(p):
 if not allowed(p):raise ValueError('此路徑不允許透過外掛處置')
 with parent(p) as (d,n):
  fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
  try:
   st=os.fstat(fd)
   if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>64*1024*1024:raise ValueError('僅處理單一一般檔案，最大 64MB')
   sha=filehash(fd);after=os.fstat(fd)
   if (st.st_ino,st.st_size,st.st_mtime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns):raise ValueError('檔案正在變更')
   yield d,n,fd,st,sha
  finally:os.close(fd)
def snapshot(path):
 try:
  with checked(Path(path)) as x:return x[4]
 except Exception:return ''
def audit(action,item,result):
 a=respond.read(D/'actions.json',[]);a.append({'time':int(time.time()),'action':action,'id':item.get('id',''),'path':item.get('path',''),'result':result});respond.save(D/'actions.json',a[-500:])
def perform(rows,key,action):
 item=rows[key];p=Path(item['path']);q=Q/key
 if action=='unexclude':
  if item['status']!='excluded':raise ValueError('非排除狀態')
  item.update(status='review',action='已取消排除，等待複核');item.pop('excluded_sha',None)
 elif action=='delete':
  if item['status']!='quarantined' or not q.is_file() or q.is_symlink() or respond.digest(q)!=item.get('sha256'):raise ValueError('僅可刪除完整的隔離檔')
  q.unlink();item.update(status='deleted',action='管理員永久刪除隔離檔')
 elif action=='restore':
  if item['status']!='quarantined' or not allowed(p) or not q.is_file() or q.is_symlink() or respond.digest(q)!=item.get('sha256'):raise ValueError('隔離檔驗證失敗')
  with parent(p) as (d,n):
   fd=os.open(n,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
   try:
    with q.open('rb') as src:
     with os.fdopen(os.dup(fd),'wb') as dst:
      import shutil;shutil.copyfileobj(src,dst)
    if snapshot(str(p))!=item['sha256']:raise ValueError('還原完整性不符')
    os.fchown(fd,item['uid'],item['gid']);os.fchmod(fd,item['mode']);os.fsync(fd)
   except Exception:
    # retain quarantine; do not unlink a path potentially replaced by another process
    raise
   finally:os.close(fd)
  q.unlink();item.update(status='restored',action='管理員已還原')
 elif action in ('exclude','quarantine'):
  if item['status'] not in ('review','restored'):raise ValueError('此狀態不可執行')
  with checked(p) as (d,n,fd,st,sha):
   if not item.get('observed_sha') or item['observed_sha']!=sha:raise ValueError('內容已變更或尚未建立快照，請重新掃描')
   if action=='exclude':
    if item.get('severity')=='high' or item.get('kind')!='可疑':raise ValueError('高風險命中不得排除')
    item.update(status='excluded',excluded_sha=sha,action='已排除此路徑與特徵（內容變更自動失效）')
   else:
    if st.st_dev!=Q.stat().st_dev:raise ValueError('跨磁碟檔案需人工處理')
    if q.exists():raise ValueError('隔離位置已存在')
    now=os.stat(n,dir_fd=d,follow_symlinks=False)
    if (now.st_dev,now.st_ino,now.st_mtime_ns,now.st_size)!=(st.st_dev,st.st_ino,st.st_mtime_ns,st.st_size):raise ValueError('檔案已變更')
    item.update(status='pending',sha256=sha,uid=st.st_uid,gid=st.st_gid,mode=stat.S_IMODE(st.st_mode),action='隔離進行中')
    respond.save(D/'incidents.json',rows)
    os.rename(n,str(q),src_dir_fd=d)
    moved=q.lstat()
    if (moved.st_dev,moved.st_ino)!=(st.st_dev,st.st_ino) or not stat.S_ISREG(moved.st_mode) or respond.digest(q)!=sha:
     item.update(status='pending',action='隔離後身分不符，保留證據請人工複核');respond.save(D/'incidents.json',rows);raise ValueError(item['action'])
    os.fchown(fd,0,0);os.fchmod(fd,0o600)
    item.update(status='quarantined',action='管理員已隔離，原路徑已移除')
 else:raise ValueError('不支援操作')
 item['acted']=int(time.time());respond.save(D/'incidents.json',rows);audit(action,item,item['action']);return item['action']
def main():
 action=sys.argv[1]
 with locked():
  rows=respond.record()
  if action=='seed':
   for v in rows.values():
    if not v.get('observed_sha') and v.get('status')=='review':v['observed_sha']=snapshot(v['path'])
   respond.save(D/'incidents.json',rows);return
  if action=='bulk':
   # never auto-remove site/config files or heuristic hits; only known hash matches in temp paths.
   count=0
   for k,v in rows.items():
    if v.get('status')=='review' and v.get('kind')=='病毒特徵命中' and respond.eligible(Path(v['path'])) and v.get('detail','').startswith('Maldet SHA256: ') and v.get('verified_sha') and v.get('verified_sha')==v.get('observed_sha'):
     try:perform(rows,k,'quarantine');count+=1
     except Exception as e:audit('bulk',v,str(e))
   print('已隔離 %d 個符合條件的感染暫存檔；可疑及正式檔案保留'%count);return
  key=sys.argv[2]
  if not re.fullmatch('[0-9a-f]{24}',key) or key not in rows:raise ValueError('無效紀錄')
  print(perform(rows,key,action))
if __name__=='__main__':
 try:main()
 except Exception as e:print(str(e));sys.exit(1)
