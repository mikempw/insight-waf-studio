// Never spawn SSH or open a network socket. Run the actual Python probe
// with an in-memory DNS peer and a simulated monotonic clock.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {registerHooks} from 'node:module';
import {Writable} from 'node:stream';

const subject=new URL('listener107-dns.mjs?fixture',import.meta.url).href;
const args=['-T','-F','/dev/null','-S','/fixture/host','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.5'];
const good='A'.repeat(16);
let state;
function reset(extra={}){
 state={calls:0,stdout:good,...extra};
}
function execFile(cmd,argv,opts,callback){
 state.calls++;
 Object.assign(state,{cmd,argv,opts});
 return {stdin:new Writable({write(bytes,_,done){
  state.probe=bytes.toString();
  done();
  queueMicrotask(()=>{
   state.onResult?.();
   callback(state.error,state.stdout,state.stderr??'');
  });
 }})};
}
globalThis.listenerMocks={execFile,lstatSync:()=>({uid:101,mode:0o600,dev:1,ino:5,isSocket:()=>true,...state.stat}),
 realpathSync:s=>state.real??s};
const mocks={
 'node:child_process':'export const {execFile}=globalThis.listenerMocks',
 'node:fs':'export const {lstatSync,realpathSync}=globalThis.listenerMocks',
};
const hooks=registerHooks({
 resolve(spec,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,spec))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[spec])};
  return next(spec,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===subject?{...out,source:'const process={getuid:()=>101};\n'+out.source}:out;
 }
});
const {listenerSamples}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.listenerMocks});
const rejects=(...input)=>assert.rejects(listenerSamples(...input),{message:'LISTENER_DNS_UNCONFIRMED'});

test('only the pinned isolated transport and three fixed phases are accepted',async()=>{
 reset();
 assert.equal(await listenerSamples(args,'ACTIVE'),good);
 assert.equal(state.cmd,'/usr/bin/ssh');
 assert.deepEqual(state.argv,[...args,'ip netns exec st94client python3 -I -S -B -']);
 assert.deepEqual(state.opts,{timeout:68000,killSignal:'SIGKILL',maxBuffer:1024,encoding:'utf8',shell:false});
 assert.ok(!state.probe.includes('192.0.2.5'));
 for(const phase of ['BEFORE','AFTER']){
  reset({stdout:'SILENT'});
  assert.equal(await listenerSamples(args,phase),'SILENT');
 }
 reset();
 for(const bad of [null,[],[...args,'echo'],...args.map((v,i)=>args.with(i,v+';')),
  ...['other','/a b','/a%h'].map(path=>args.with(4,path)),args.with(8,'root@localhost')])
  await rejects(bad,'ACTIVE');
 for(const bad of ['active','ACTIVE\n','ACTIVE;echo',null,[],{},false])await rejects(args,bad);
 await rejects(args,'AFTER','extra');
 await rejects(args);
 assert.equal(state.calls,0);
 for(const patch of [{real:'/other'},{stat:{uid:0}},{stat:{mode:0o666}},{stat:{isSocket:()=>false}}]){
  reset(patch);
  await rejects(args,'ACTIVE');
  assert.equal(state.calls,0);
 }
});

test('timeouts, stderr, malformed results and changed transport identities are never success',async()=>{
 for(const patch of [{stdout:'SILENT'},{stdout:good+'\n'},{stdout:good+'A'},{stdout:good.slice(1)},
  {stdout:'B'+good.slice(1)},{stderr:'device text'},{error:Error('timeout')},{onResult:()=>{state.stat={ino:7}}}]){
  reset(patch);
  await rejects(args,'ACTIVE');
 }
 for(const phase of ['BEFORE','AFTER'])for(const stdout of [good,'SILENT\n','','silent']){
  reset({stdout});await rejects(args,phase);
 }
});

test('wire protocol, strict cleanup, bounded startup and zero retries after activation',async()=>{
 const scripts={};
 for(const phase of ['ACTIVE','BEFORE','AFTER']){
  reset({stdout:phase==='ACTIVE'?good:'SILENT'});
  await listenerSamples(args,phase);
  scripts[phase]=state.probe;
 }
 const child=spawnSync(process.platform==='win32'?'python':'python3',['-I','-S','-B','-'],{
  input:'scripts='+JSON.stringify(scripts)+'\n'+synthetic,
  windowsHide:true,encoding:'utf8',timeout:15000
 });
 assert.ifError(child.error);
 assert.equal(child.status,0,child.stderr);
 assert.equal(child.stderr,'');
 assert.equal(child.stdout,'passed');
});

const synthetic=String.raw`import contextlib,errno,io,os,signal,socket,struct,sys,time
def never_live(event,args):
 if event=="socket.__new__": raise AssertionError("live socket")
sys.addaudithook(never_live)
udp,tcp=socket.SOCK_DGRAM,socket.SOCK_STREAM
target=("198.18.77.6",53)
client=("198.18.77.2",43007)
qname=b"\x02qa\x07example\x07invalid\x00"
question=qname+b"\x00\x01\x00\x01"
record=b"\xc0\x0c"+struct.pack("!HHIH",1,1,30,4)+bytes([198,18,77,3])
socket.SO_BINDTODEVICE=25
signal.SIGALRM=14
signal.ITIMER_REAL=0
signal.signal=lambda *args:None
signal.setitimer=lambda kind,seconds:timers.append((kind,seconds))
socket.if_nameindex=lambda:[(1,"lo"),(2,"eth0")]+([(3,"other")] if fault=="interface" else [])
os.path.samefile=lambda a,b:(a,b)==("/run/netns/st94client","/proc/self/ns/net") and fault!="namespace"
os.urandom=lambda n:b"\xff\xfe"
time.monotonic=lambda:clock[0]
def advance(seconds): clock[0]+=seconds
time.sleep=advance
def open_fixture(path,mode,encoding):
 assert (path,mode,encoding)==("/sys/class/net/eth0/address","rt","ascii")
 return io.StringIO("02:00:00:94:01:02\n" if fault!="mac" else "02:00:00:94:01:03\n")
class Peer:
 def __init__(self,family,kind):
  assert family==socket.AF_INET and kind in (udp,tcp)
  self.kind=kind
  calls.append(kind)
  self.index=len(calls)
  self.bound=False
  self.sent=False
  self.connected=False
  self.reply=b""
 def __enter__(self): return self
 def __exit__(self,*args): closed.append(self.index)
 def setsockopt(self,level,key,value):
  assert (level,key,value)==(socket.SOL_SOCKET,25,b"eth0\x00")
  self.bound=True
 def bind(self,address):
  assert self.bound and address==("198.18.77.2",0)
  if fault=="bind": raise OSError(errno.EADDRNOTAVAIL,"bind")
 def getsockname(self):
  return client if fault!="source" else ("198.18.77.1",43007)
 def settimeout(self,seconds):
  assert 0<seconds<=2.501
  self.wait=seconds
 def timeout(self):
  advance(self.wait)
  raise socket.timeout()
 def connect(self,address):
  assert address==target and self.bound
  if fault=="route": raise OSError(errno.ENETUNREACH,"route")
  if self.kind==tcp:
   if fault=="tcp-loss": self.timeout()
   if phase!="ACTIVE" and fault!="active-tcp":
    if fault=="silence": self.timeout()
    raise ConnectionRefusedError(errno.ECONNREFUSED,"refused")
  self.connected=True
 def getpeername(self):
  assert self.connected
  return target if fault!="target" else (target[0],54)
 def build(self,query):
  assert self.connected and not self.sent
  self.sent=True
  assert query==struct.pack("!HHHHHH",(65534+self.index)%65536,0x100,1,0,0,0)+question
  ident=(65534+self.index+(fault=="wrong-id"))%65536
  flags={"rcode":0x8103,"partial":0x8300,"query":0x100,"opcode":0x8900}.get(fault,0x8580)
  rr=record
  if fault=="wrong-answer": rr=rr[:-1]+b"\x04"
  if fault=="type": rr=rr[:2]+b"\x00\x1c"+rr[4:]
  if fault=="owner": rr=b"\xc0\x0d"+rr[2:]
  if fault=="uncompressed": rr=qname+rr[2:]
  q=question if fault!="question" else question.replace(b"qa",b"qb")
  return struct.pack("!HHHHHH",ident,flags,1,2 if fault=="multiple" else 1,0,0)+q+rr+(b"X" if fault=="trailing" else b"")
 def send(self,query):
  assert self.kind==udp
  self.reply=self.build(query)
  return len(query)-(fault=="short-send")
 def recvfrom(self,n):
  assert self.sent and n==513
  if phase!="ACTIVE" and fault!="active-udp":
   if fault=="early-timeout": raise socket.timeout()
   if fault=="silence": self.timeout()
   raise OSError(errno.EHOSTUNREACH,"absent")
  if fault=="startup" and self.index==1: self.timeout()
  if fault=="never" or (fault=="loss" and self.index==3): self.timeout()
  if fault=="late": advance(2.51)
  return self.reply,target if fault!="peer" else (target[0],54)
 def sendall(self,frame):
  assert self.kind==tcp and len(frame)-2==int.from_bytes(frame[:2],"big")
  packet=self.build(frame[2:])
  self.reply=struct.pack("!H",513 if fault=="oversize" else len(packet))+packet
  if fault=="short": self.reply=self.reply[:-1]
 def recv(self,n):
  assert self.sent and 0<n<=512
  if fault=="drip": advance(0.3)
  data=self.reply[:1]
  self.reply=self.reply[1:]
  return data
socket.socket=Peer
def exercise(stage,mode,ok,count=None):
 global phase,fault,clock,calls,timers,closed
 phase,fault=stage,mode
 clock,calls,timers,closed=[0],[],[],[]
 output=io.StringIO()
 with contextlib.redirect_stdout(output):
  try: exec(scripts[phase],{"open":open_fixture})
  except (SystemExit,OSError):
   assert not ok and output.getvalue()=="",(stage,mode,calls)
  else:
   assert ok and output.getvalue()==("A"*16 if phase=="ACTIVE" else "SILENT"),(stage,mode,calls)
 assert timers==[(0,62)] and len(closed)==len(calls)
 if count is not None: assert len(calls)==count,(stage,mode,calls)
 if ok: assert calls==([udp] if mode=="startup" else [])+[udp,tcp]*(8 if stage=="ACTIVE" else 2)
for phase in ["BEFORE","AFTER"]:
 for fault in ["silence","refused"]: exercise(phase,fault,True,4)
 for fault in ["active-udp","active-tcp","route","early-timeout","namespace","source","bind","interface","mac"]:
  exercise(phase,fault,False)
for fault in ["normal","uncompressed","startup"]: exercise("ACTIVE",fault,True)
for fault in ["wrong-id","opcode","partial","multiple","query","rcode","wrong-answer","type","owner","question",
              "trailing","peer","target","source","late","short-send","mac","namespace","interface","route","bind"]:
 exercise("ACTIVE",fault,False)
for fault in ["oversize","short","drip","tcp-loss"]: exercise("ACTIVE",fault,False,2)
exercise("ACTIVE","loss",False,3)
exercise("ACTIVE","never",False)
assert clock[0]<=18 and len(calls)<=7
print("passed",end="")
`;
