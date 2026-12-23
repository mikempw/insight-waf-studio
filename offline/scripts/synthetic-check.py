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

t=time.monotonic()
r=run('synthetic','10000')
assert r['status']=='PASS' and r['verified_rollbacks']==5000 and r['expected_rejections_blocked']==5000
assert r['injected_interruptions']==r['recovered']==4000 and r['native_agreement'] is None
assert run('benchmark','examples/benchmark.json','--dry-run')['sent']==0
assert run('benchmark','examples/benchmark.json','--replay','examples/fixture-recording.json')['device']['decisive']==0
print(json.dumps(r,indent=2))
print('Socket access blocked throughout. Elapsed seconds',round(time.monotonic()-t,2))
