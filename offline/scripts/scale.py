import ctypes as ct, time,json,tempfile,subprocess,pathlib,resource
lib=ct.CDLL('libseccomp.so.2')
lib.seccomp_init.restype=ct.c_void_p
lib.seccomp_rule_add.argtypes=[ct.c_void_p,ct.c_uint32,ct.c_int,ct.c_uint]
lib.seccomp_load.argtypes=[ct.c_void_p]
def restrict():
 ctx=lib.seccomp_init(0x7fff0000)
 for syscall in [b'socket',b'connect',b'sendto',b'sendmsg',b'bind',b'listen']:
  assert lib.seccomp_rule_add(ctx,0x80000000,lib.seccomp_syscall_resolve_name(syscall),0)==0
 assert lib.seccomp_load(ctx)==0
bin='bin/linux-x86_64/bigip-offline'
def run(*args):
 p=subprocess.run([bin,*args],preexec_fn=restrict,capture_output=True)
 assert p.returncode in [0,1,2,3],(p.returncode,p.stderr[:200])
 return json.loads(p.stdout)
assert subprocess.run(['python3','-c','import socket;socket.socket()'],preexec_fn=restrict).returncode<0
for mode,args in [('inventory',[]),('audit',[]),('merge',['examples/change.conf']),('compare',['examples/bigip.conf'])]:
 print('Sockets blocked',mode,run(mode,'examples/bigip.conf',*args)['status'])
for cmd,result in [
  (['certificate','shop.example.invalid','examples/tls/chain.pem','examples/tls/root.pem','--public-key','examples/tls/expected.pub'],'PASS'),
  (['waf','examples/waf/proposed.json','--previous','examples/waf/baseline.json'],'REVIEW'),
  (['irule','examples/shop.tcl','--config','examples/bigip.conf'],'REVIEW')]:
 r=run(*cmd);assert r['status']==result;print('Sockets blocked',cmd[0],r['status'])
r=run('transaction','examples/flow.conf','examples/flow.tmsh','--flow','examples/request.json','--rollback','examples/flow-rollback.tmsh')
assert r['flow']['status']=='CHANGED' and r['flow']['rollback']['matches_modeled_path']
print('Sockets blocked, checkout and rollback',r['status'])
with tempfile.TemporaryDirectory() as root:
 d=pathlib.Path(root)
 with (d/'bigip.conf').open('w') as f:
  for i in range(10000):
   print('ltm node /Common/n%d { address 10.0.%d.%d connection-limit 1000 }'%(i,i//250,i%250+1),file=f)
   print('ltm pool /Common/p%d { members { /Common/n%d:8080 { } } monitor /Common/http }'%(i,i),file=f)
   print('ltm virtual /Common/v%d { destination /Common/10.1.%d.%d:443 ip-protocol tcp pool /Common/p%d profiles { /Common/tcp { } } }'%(i,i//250,i%250+1,i),file=f)
 (d/'test.conf').write_text('ltm node /Common/n9999 { connection-limit 900 }')
 t=time.monotonic()
 r=run('merge',d/'bigip.conf',d/'test.conf')
 print(r['baseline_objects'],r['affected'],r['status'],round(time.monotonic()-t,3),'sec',resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'KiB peak')
 assert len(r['affected'])==2 and r['status']=='PASS'
 assert r['rollback_gate']['verified'] and r['change_report']['pools_checked']==1
 assert r['dependency_map']['virtual_count']==1 and r['dependency_map']['indirect']==1
 (d/'change.tmsh').write_text('\n'.join('modify ltm virtual v%d pool p%d'%(i,i+1) for i in range(1000)))
 (d/'rollback.tmsh').write_text('\n'.join('modify ltm virtual v%d pool p%d'%(i,i) for i in range(999,-1,-1)))
 (d/'request.json').write_text(json.dumps(dict(source='192.0.2.1',destination='10.1.0.1',protocol='tcp',port=443)))
 t=time.monotonic()
 r=run('transaction',d/'bigip.conf',d/'change.tmsh','--rollback',d/'rollback.tmsh','--flow',d/'request.json')
 assert r["flow"]["before"]["pool"]=="/Common/p0" and r["flow"]["after"]["pool"]=="/Common/p1" and r["flow"]["rollback"]["matches_modeled_path"]
 print("Large flow",r["flow"]["status"])
 print('Sockets blocked, transaction',r['baseline_objects'],r['staged_count'],r['status'],r['manual_rollback']['status'],round(time.monotonic()-t,3),'sec',resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'KiB peak')
 assert r['status']=='PASS' and r['staged_count']==1000 and r['manual_rollback']['status']=='PASS' and r['rollback']['matches_baseline']
 assert r['generated_rollback']['status']=='PASS' and r['generated_rollback']['command_count']==1000
 assert r['virtual_impact']['direct']==1000 and r['virtual_impact']['count']==1000
 m=r['dependency_map']
 assert r['change_report']['pools_checked']==1000 and r['change_report']['rollback']['gate']['verified']
 assert m['virtual_count']==1000 and m['application_count']==1000 and m['direct']==1000 and len(m['changes'])==1000
 assert m['before']['shared_count']==0 and m['after']['shared_count']==2
 print('1,000 edits, 1,000 impacted applications and two newly shared dependencies verified')
 result=run('transaction',d/'bigip.conf',d/'change.tmsh','--write-rollback',d/'generated.tmsh')
 assert result['rollback_written'] and (d/'generated.tmsh').read_text()==r['generated_rollback']['script']
 again=run('transaction',d/'bigip.conf',d/'change.tmsh','--rollback',d/'generated.tmsh')
 assert again['status']=='PASS' and again['manual_rollback']['matches_baseline']
 print('1,000 generated commands exported and replayed with sockets blocked')
 with (d/'cases.csv').open('w') as f:
  print('id,application,source,destination,port,protocol,expected_pool',file=f)
  for i in range(5000):
   print('case-%d,app-%d,203.0.113.7,10.1.%d.%d,443,tcp,/Common/p%d'%(i,i//50,i//250,i%250+1,i+int(i<1000)),file=f)
 t=time.monotonic()
 r=run('transaction',d/'bigip.conf',d/'change.tmsh','--rollback',d/'rollback.tmsh','--suite',d/'cases.csv')
 print('Sockets blocked, 5k suite on large configuration',r['status'],r['suite']['summary'],round(time.monotonic()-t,3),'sec',resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'KiB peak')
 assert r['status']=='PASS' and r['suite']['summary']['changed']==1000 and r['suite']['summary']['rollback_restored']==5000 and r['suite']['summary']['pass']==5000
 assert len(r['suite']['applications'])==100 and r['suite']['affected_applications']==20
for path,expected in [('recovery','FAIL'),('resilience','REVIEW')]:
 r=run('review','examples/jobs/'+path+'.json')
 assert r['status']==expected
assert run('benchmark','examples/benchmark.json','--dry-run')['sent']==0
print('Recovery, resilience and benchmark preview completed with socket access denied.')
