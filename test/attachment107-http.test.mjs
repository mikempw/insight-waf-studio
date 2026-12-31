// Never spawn SSH or open a network socket. Run the actual Python probe
// with an in-memory HTTP peer and a simulated monotonic clock.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {registerHooks} from 'node:module';
import {Writable} from 'node:stream';

const subject=new URL('attachment107-http.mjs?fixture',import.meta.url).href;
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
globalThis.attachmentMocks={execFile,lstatSync:()=>({uid:101,mode:0o600,dev:1,ino:5,isSocket:()=>true,...state.stat}),
 realpathSync:s=>state.real??s};
const mocks={
 'node:child_process':'export const {execFile}=globalThis.attachmentMocks',
 'node:fs':'export const {lstatSync,realpathSync}=globalThis.attachmentMocks',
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
const {attachmentSamples}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.attachmentMocks});
const rejects=(...input)=>assert.rejects(attachmentSamples(...input),{message:'ATTACHMENT_HTTP_UNCONFIRMED'});

test('the only allowed operation is the fixed isolated client sample on the pinned private socket',async()=>{
 reset();
 assert.equal(await attachmentSamples(args),good);
 assert.equal(state.calls,1);
 assert.equal(state.cmd,'/usr/bin/ssh');
 assert.deepEqual(state.argv,[...args,'ip netns exec st94client python3 -']);
 assert.equal(state.opts.shell,false);
 assert.equal(state.opts.killSignal,'SIGKILL');
 assert.equal(state.opts.timeout,65000);
 assert.equal(state.opts.maxBuffer,1024);
 assert.ok(!state.probe.includes('192.0.2.5'));
 reset();
 for(const bad of [null,[],[...args,'echo'],...args.map((v,i)=>args.with(i,v+';')),
  ...['other','/socket%h','/a b'].map(path=>args.with(4,path)),args.with(8,'host'),args.with(8,'admin@192.0.2.5')])
  await rejects(bad);
 await rejects(args,'/');
 assert.equal(state.calls,0);
 for(const patch of [{real:'/other'},{stat:{uid:0}},{stat:{mode:0o666}},{stat:{isSocket:()=>false}}]){
  reset(patch);
  await rejects(args);
  assert.equal(state.calls,0);
 }
});

test('SSH failure, timeout, mixed results and changes to the pinned transport never return samples',async()=>{
 for(const patch of [{stdout:good+'\n'},{stdout:good+'A'},{stdout:good.slice(1)},{stdout:good.replace('A','B')},
   {stderr:'sensitive error'},{error:Error('timeout')},{onResult:()=>{state.stat={ino:7}}}]){
  reset(patch);
  await rejects(args);
  assert.equal(state.calls,1);
 }
 const changed=[...args];
 reset({onResult:()=>{changed[8]='root@192.0.2.6'}});
 await rejects(changed);
});

const peer=String.raw`import http.client,signal,time,errno,io,sys
case=sys.argv[1]
clock=0
opened=closed=sent=0
signal.SIGALRM=1
signal.ITIMER_REAL=2
def install(sig,f):
 global interrupt
 interrupt=f
signal.signal=install
signal.setitimer=lambda which,value:None
def wait(duration):
 global clock
 assert duration>0
 clock+=duration
 assert clock<25
time.sleep=wait
time.monotonic=lambda:clock
class Wire:
 def makefile(self,*args):
  status=503 if faulty and case=="status" else 200
  body=(dict(wrong=b"B",extra=b"AA",newline=b"A\n",empty=b"").get(case,b"A") if faulty else b"A")
  length=2 if faulty and case=="partial" else len(body)
  return io.BytesIO(b"HTTP/1.1 %d Test\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"%(status,length)+body)
class Fixture:
 def __init__(self,host,port,timeout):
  global opened,faulty
  assert (host,port,timeout)==("198.18.77.3",80,2.5)
  opened+=1
  faulty=sent==8
 def connect(self):
  if case=="missing" or case=="warmup" and opened<=3 or case=="lost" and faulty:
   raise ConnectionRefusedError(errno.ECONNREFUSED,"fixture")
 def putrequest(self,method,path,skip_accept_encoding):
  assert (method,path,skip_accept_encoding)==("GET","/",True)
 def putheader(self,name,value):
  assert (name,value)==("Connection","close")
 def endheaders(self):
  global sent
  sent+=1
 def getresponse(self):
  if case=="late" and faulty: wait(2.5)
  if case=="timeout" and faulty: interrupt()
  if case=="broken" and faulty: raise http.client.RemoteDisconnected()
  r=http.client.HTTPResponse(Wire())
  r.begin()
  return r
 def close(self):
  global closed
  closed+=1
  print(opened,closed,sent,clock,file=sys.stderr)
http.client.HTTPConnection=Fixture
`;
test('only initial connection failures can settle. Sixteen complete fresh HTTP 200 A responses are mandatory',async()=>{
 reset();
 await attachmentSamples(args);
 for(const scenario of ['ok','warmup','missing','status','wrong','extra','newline','empty','partial','late','timeout','lost','broken']){
  const r=spawnSync(process.platform==='win32'?'python':'python3',['-I','-B','-S','-',scenario],{
   input:peer+state.probe,timeout:5000,windowsHide:true,encoding:'utf8'});
  assert.ifError(r.error);
  const rows=r.stderr.split(/\r?\n/).filter(s=>/^\d+ \d+ \d+ [\d.]+$/.test(s));
  const [opened,closed,sent,seconds]=rows.at(-1).split(' ').map(Number);
  assert.equal(opened,closed);
  if(['ok','warmup'].includes(scenario)){
   assert.equal(r.status,0,r.stderr);
   assert.equal(r.stdout,good);
   assert.equal(sent,16);
   assert.equal(opened,scenario==='ok'?16:19);
  }else{
   assert.equal(r.status,1,scenario);
   assert.equal(r.stdout,'');
   assert.equal(sent,scenario==='missing'?0:scenario==='lost'?8:9,scenario);
   assert.ok(seconds<=20);
  }
 }
});
