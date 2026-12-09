import os,json,subprocess,time
from pathlib import Path
D=Path('/var/lib/vps-security')
MODES=('quick','web','full','rootkit','docker','virus','process','update')
def read(n,default):
 try:return json.loads((D/n).read_text())
 except:return default
def cmd(args):
 try:
  p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,universal_newlines=True,timeout=8)
  return p.returncode,p.stdout.strip()
 except Exception as e:return 99,str(e)
class vps_security_main:
 def status(self,args):
  s=read('status.json',{'state':'never','findings':[],'errors':[]})
  active=cmd(['systemctl','is-active','vps-security-scan.service'])[1] in ('active','activating')
  if s.get('state')=='running' and not active:s['state']='interrupted'
  db=read('maldet-db.json',{})
  mem={}
  for line in open('/proc/meminfo'):
   k,v=line.split(':',1)
   if k in ('MemTotal','MemAvailable'):mem[k]=int(v.split()[0])
  disk=os.statvfs('/')
  timers={x:cmd(['systemctl','is-enabled','vps-security-'+x+'.timer'])[1]=='enabled' for x in ('web','rootkit','full','docker','process')}
  return {'status':True,'scan':s,'plugin_version':json.loads(Path(__file__).with_name('info.json').read_text())['versions'],'plugin_update':read('plugin-update.json',{}),'plugin_auto':read('plugin-update-config.json',{'auto':True}).get('auto',True),'actions':read('actions.json',[])[-30:],'backup':read('backup-info.json',{}),'nginx':read('nginx-status.json',{}),'nginx_history':read('nginx-history.json',[])[-24:],'nginx_timer':cmd(['systemctl','is-active','vps-security-nginx.timer'])[1],'incidents':sorted(read('incidents.json',{}).values(),key=lambda x:(x.get('severity')=='high',x.get('last',0)),reverse=True)[:300],'auto_response':read('response-config.json',{'auto':True}).get('auto',True),'active':active,'history':[{k:v for k,v in h.items() if k not in ('findings','errors')} for h in read('history.json',[])][-20:],'db':db.get('updated',0),'db_info':db,'load':round(os.getloadavg()[0]/os.cpu_count()*100,1),'ram':round(100*(1-mem['MemAvailable']/mem['MemTotal']),1),'disk':round(100*(1-disk.f_bavail/disk.f_blocks),1),'timers':timers,'fail2ban':cmd(['systemctl','is-active','fail2ban'])[1],'db_timer':cmd(['systemctl','is-active','vps-security-db.timer'])[1],'engine_version':'Maldet 2.0.1 / YARA 3.9.0','db_message':db.get('message','等待病毒庫驗證')}
 def start(self,args):
  m=args.get('mode','')
  if m not in MODES:return {'status':False,'msg':'不支援的掃描模式'}
  if cmd(['systemctl','is-active','vps-security-scan.service'])[1] in ('active','activating'):return {'status':False,'msg':'已有掃描進行中'}
  rc,out=cmd(['/usr/local/sbin/vps-security-start',m])
  return {'status':rc==0,'msg':out or ('已送出掃描' if rc==0 else '啟動失敗')}
 def stop(self,args):
  rc,out=cmd(['systemctl','stop','--no-block','vps-security-scan.service'])
  return {'status':rc==0,'msg':out or '已送出停止指令'}
 def schedule(self,args):
  m=args.get('mode','')
  if m not in ('web','rootkit','full','docker','process'):return {'status':False,'msg':'不支援的排程'}
  enabled=args.get('enabled','')=='1'
  rc,out=cmd(['systemctl','enable' if enabled else 'disable','--now','vps-security-'+m+'.timer'])
  return {'status':rc==0,'msg':out or '設定已儲存'}

 def response_config(self,args):
  rc,out=cmd(['/usr/bin/python3','/opt/vps-security/respond.py','config','1' if args.get('enabled')=='1' else '0'])
  return {'status':rc==0,'msg':out or '自動隔離設定已儲存'}
 def restore(self,args):
  return self.incident_action(args,'restore')
 def incident_action(self,args,forced=None):
  import re
  from flask import request,session
  if request.method!='POST' or session.get('uid') not in (1,'1'):return {'status':False,'msg':'僅允許已登入管理員 POST 操作'}
  action=forced or args.get('operation','');key=args.get('id','')
  if action not in ('exclude','unexclude','quarantine','restore','delete','bulk'):return {'status':False,'msg':'不支援操作'}
  if action!='bulk' and not re.fullmatch('[0-9a-f]{24}',key):return {'status':False,'msg':'無效紀錄'}
  if args.get('confirm','')!='1':return {'status':False,'msg':'需要確認操作'}
  rc,out=cmd(['/usr/bin/python3','/opt/vps-security/manage.py',action,key])
  return {'status':rc==0,'msg':out or ('操作完成' if rc==0 else '操作失敗')}
 def nginx_check(self,args):
  rc,out=cmd(['systemctl','start','--no-block','vps-security-nginx.service'])
  return {'status':rc==0,'msg':out or '已送出 Nginx 安全檢查'}
 def nginx_schedule(self,args):
  enabled=args.get('enabled','')=='1'
  rc,out=cmd(['systemctl','enable' if enabled else 'disable','--now','vps-security-nginx.timer'])
  return {'status':rc==0,'msg':out or 'Nginx 巡檢排程已更新；核心防火牆維持生效'}

 def plugin_update(self,args):
  from flask import request,session
  if request.method!='POST' or session.get('uid') not in (1,'1'):return {'status':False,'msg':'僅允許已登入管理員 POST 操作'}
  action=args.get('operation','')
  if action not in ('check','apply'):return {'status':False,'msg':'不支援操作'}
  if action=='apply' and args.get('confirm')!='1':return {'status':False,'msg':'需要確認更新'}
  rc,out=cmd(['systemctl','start','--no-block','vps-security-plugin-update@'+action+'.service'])
  return {'status':rc==0,'msg':out or '已送出版本更新要求'}
 def plugin_update_config(self,args):
  from flask import request,session
  import tempfile
  if request.method!='POST' or session.get('uid') not in (1,'1'):return {'status':False,'msg':'僅允許已登入管理員 POST 操作'}
  enabled=args.get('enabled')=='1'
  fd,p=tempfile.mkstemp(dir=str(D),prefix='.update-config-')
  with os.fdopen(fd,'w') as f:json.dump({'auto':enabled},f)
  os.replace(p,str(D/'plugin-update-config.json'))
  return {'status':True,'msg':'已啟用自動更新' if enabled else '已改為只檢查版本'}
