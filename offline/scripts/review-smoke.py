"""Exercise CLI signature workflow using disposable test keys and a synthetic change."""
import json,os,subprocess,tempfile,sys
from pathlib import Path
tool=os.environ.get("BIGIP_OFFLINE_BIN","bin/linux-x86_64/bigip-offline")
def call(*args):
 r=subprocess.run([tool,*args],capture_output=True)
 assert r.returncode in (0,1,2,3),r.stderr[:100]
 return json.loads(r.stdout)
def demo(d):
 def save(k,v):
  (d/k).write_text(json.dumps(v))
  return d/k
 packet=call('review','examples/jobs/package.json')
 p=packet['package']
 base=Path('examples/risk.conf').read_text()
 job=dict(operation='approval',ticket='CHG-025',base=base,current=base,package=p,pin=packet['pin'])
 trust={}
 for role in ('author','reviewer'):
  k=call('new-review-key',d/role)
  trust[role]=dict(id=role+'-demo',public_key=k['public_key'])
  assert (d/role).stat().st_mode&0o777==0o600
  assert call('new-review-key',d/role)['status']=='ERROR'
 t=save('trust.json',trust)
 save('package.json',p)
 def check(*args):return call('review-signatures',save('job.json',job),t,*args)
 assert check()['state']=='DRAFT',check()
 assert check('approve',d/'reviewer')['decision']=='BLOCK'
 s=check('submit',d/'author','--out',d/'submitted.json')
 assert json.loads((d/'submitted.json').read_text())==s['receipt']
 assert check('submit',d/'author','--out',d/'submitted.json')['status']=='ERROR'
 assert s['state']=='SUBMITTED',s
 job['receipt']=s['receipt']
 assert check('approve',d/'author')['decision']=='BLOCK'
 assert check('reject',d/'reviewer')['state']=='REJECTED'
 a=check('approve',d/'reviewer')
 assert a['state']=='APPROVED' and a['status']=='PASS',a
 job['receipt']=a['receipt']
 assert check()==a
 save('receipt.json',a['receipt'])
 job['current']=base.replace('192.0.2.11','192.0.2.12')
 assert check()['decision']=='BLOCK'
 job['current']=base
 job['ticket']='CHG-026'
 assert check()['decision']=='BLOCK'
 job['ticket']='CHG-025'
 job['receipt']['events'][0]['time']-=1
 assert check()['decision']=='BLOCK'
 return packet['pin']
if __name__=='__main__':
 with tempfile.TemporaryDirectory() as tmp:demo(Path(tmp))
 print('Two-key approval, rejection, tampering, permissions, ticket and drift checks passed.')
