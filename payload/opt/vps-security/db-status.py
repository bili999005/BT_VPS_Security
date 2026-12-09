import json,os,sys,time
from malware import dbinfo
p='/var/lib/vps-security/maldet-db.json'
d=dbinfo();d['message']='獨立病毒庫已就緒' if d['updated'] else '病毒庫尚未就緒'
if len(sys.argv)>1:d['message']=sys.argv[1]
d['checked']=int(time.time())
with open(p+'.tmp','w') as f:json.dump(d,f,ensure_ascii=False)
os.chmod(p+'.tmp',0o600);os.replace(p+'.tmp',p)
