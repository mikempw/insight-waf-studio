"""Run local command checks on synthetic fixtures only. No SSH or REST."""
from pathlib import Path
import json,subprocess,tempfile
tool='bin/linux-x86_64/bigip-offline'
def review(obj):
 p=subprocess.run([tool,'review','-'],input=json.dumps(obj).encode(),capture_output=True)
 return p.returncode,json.loads(p.stdout)
def example(k):
 return json.loads(Path('examples/jobs/'+k+'.json').read_text())
def main():
 r=review(example('verify'))[1]
 assert r['rollback_gate']['verified'] and r['suite']['summary']['rollback_restored']==2
 for k in ['ha','compatibility','parity']:
  code,r=review(example(k))
  assert r['status']=='REVIEW' and code==2
 p=example('package')
 rc,envelope=review(p)
 assert rc==0 and envelope['package']['plan']['rollback']
 q=dict(operation='preflight',base=p['base'],package=envelope['package'],pin=envelope['pin'],current=p['base'])
 assert review(q)[1]['rollback_verified']
 q['current']=p['base'].replace('192.0.2.10','192.0.2.5')
 assert review(q)[0]==1
 q.update(operation='postchange',current=p['base'].replace('/Common/http','/Common/tcp'))
 assert review(q)[1]['rollback_verified']
 ci=['scripts/ci-review.sh','transaction','examples/risk.conf','examples/risk.tmsh','--suite','examples/risk.csv','--rollback']
 for name,code in [('risk-rollback',2),('risk-incomplete',1)]:
  r=subprocess.run(ci+['examples/'+name+'.tmsh'],capture_output=True)
  assert r.returncode==code
 # Test the local assembler with synthetic bytes only. No device result is recorded.
 with tempfile.TemporaryDirectory() as d:
  dest=Path(d)
  for k in ['base','change']:(dest/k).write_text(p[k])
  fake=dict(mode='trusted-comparison',observation={'source':'device','status':'NATIVE_PASS','target_version':'17.5.1.6','fingerprints':{}})
  (dest/'test-record').write_text(json.dumps(fake))
  (dest/'manifest').write_text(json.dumps([dict(id='unverified',base='base',change='change',report='test-record',target='17.5.1.6',alignment_confirmed=False)]))
  subprocess.run(['scripts/paired-cases.py',dest/'manifest',dest/'job'],check=True)
  assert review(json.loads((dest/'job').read_text()))[1]['device']['excluded']==1
 print('All offline jobs, CI exits and paired-case assembler passed.')
if __name__=='__main__':main()
