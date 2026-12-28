// Exercise both legacy probes with a synthetic clock and in-memory responses.
// Neither fixture uses SSH, a listener, a real timer or a device.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import childProcess from 'node:child_process';
import {EventEmitter} from 'node:events';
import {syncBuiltinESMExports} from 'node:module';
import {sample} from '../scripts/studio-live.mjs';
import {trialHttp} from './rc50-journal.mjs';

test('priority CLI requires one complete byte within 2000 ms even with delayed timer callbacks',async t=>{
 let now=0,trial,requests=0,timer;
 t.mock.method(performance,'now',()=>now);
 t.mock.method(globalThis,'setTimeout',(fn,delay)=>{
  assert.equal(delay,1875);
  assert.equal(timer,undefined);
  return timer=fn;
 });
 t.mock.method(globalThis,'clearTimeout',id=>{
  assert.equal(id,timer);
  timer=undefined;
 });
 t.mock.method(http,'get',(opts,reply)=>{
  assert.equal(opts.host,'192.0.2.2');
  assert.equal(opts.agent,false);
  requests++;
  const request=new EventEmitter(),response=new EventEmitter();
  now=125; // Connection setup consumes part of the total deadline.
  request.destroy=()=>{request.destroyed=true;request.emit('close')};
  queueMicrotask(()=>{
   if(trial.fire)return timer();
   if(trial.close)return request.destroy();
   now=trial.headers??250;
   Object.assign(response,{complete:trial.complete??true,statusCode:trial.status??200});
   reply(response);
   if(request.destroyed)return;
   now=trial.data??500;
   response.emit('data',Buffer.from(trial.body??'A'));
   if(request.destroyed)return;
   now=trial.end??700;
   response.emit('end');
   request.emit('close');
  });
  return request;
 });
 syncBuiltinESMExports();
 try{
  for(const [params,expected] of [
   [{end:1999.875},'A'],[{body:'B'},'B'],[{headers:2000},'?'],[{data:2000},'?'],
   [{end:2000},'?'],[{end:3000},'?'],[{complete:false},'?'],[{fire:true},'?'],
   [{close:true},'?'],[{body:'AA'},'?'],[{status:503,body:'B'},'?']
  ]){
   trial=params;
   now=0;
   const before=requests;
   assert.equal(await sample('192.0.2.2'),expected,JSON.stringify(params));
   assert.equal(requests,before+1);
   assert.equal(timer,undefined);
  }
 }finally{
  t.mock.restoreAll();
  syncBuiltinESMExports();
 }
});

test('legacy attended trial rejects partial, late and interrupted HTTP including the deliberate 503 control',t=>{
 const run=childProcess.spawnSync;
 const prelude=String.raw`import http.client,io,signal,time
signal.SIGALRM=1
signal.ITIMER_REAL=2
alarms=[]
opened=[]
closed=[]
now=10
time.monotonic=lambda:now
def install(sig,callback):
 global alarm
 alarm=callback
signal.signal=install
signal.setitimer=lambda timer,value:alarms.append((timer,value))
class Source:
 def makefile(self,*args):
  status=503 if index in (2,4,5,8) else 200
  body=b"B" if index in (1,2,4,5,8) else b"A"
  if index==6: body=b"AA"
  size=2 if index in (3,4) else len(body)
  return io.BytesIO(b"HTTP/1.1 %d fixture\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"%(status,size)+body)
class Connection:
 def __init__(self,host,port,timeout):
  global index,start
  assert timeout==2
  start=now
  index=len(opened)
  opened.append(index)
 def request(self,method,path,headers):
  global now
  assert method=="GET" and path=="/" and headers=={"Connection":"close"}
  now+=0.75
  if index==9: alarm()
 def getresponse(self):
  global now
  if index==10: alarm()
  now=start+{0:1.999,5:2,7:2,8:3}.get(index,1)
  response=http.client.HTTPResponse(Source())
  response.begin()
  if index==11: response.read=lambda size:alarm()
  return response
 def close(self): closed.append(index)
http.client.HTTPConnection=Connection
`;
 let calls=0;
 t.mock.method(childProcess,'spawnSync',(cmd,args,{input})=>{
  calls++;
  assert.equal(cmd,'/usr/bin/ssh');
  assert.deepEqual(args,['ip netns exec st94client python3 -']);
  const result=run(process.platform==='win32'?'python':'python3',['-I','-B','-S','-'],{
   input:prelude+input+'\nassert alarms==[(2,2),(2,0)]*16 and opened==closed==list(range(16))\n',
   encoding:'utf8',timeout:5000
  });
  assert.equal(result.status,0,result.stderr||result.error?.message);
  return result;
 });
 syncBuiltinESMExports();
 try{
  assert.equal(trialHttp([]),'ABX'+'?'.repeat(9)+'AAAA');
  assert.equal(calls,1);
 }finally{
  t.mock.restoreAll();
  syncBuiltinESMExports();
 }
});
