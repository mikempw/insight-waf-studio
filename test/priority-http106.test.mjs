// The legacy lab runner has a 2 s budget and a deliberate 503 control.
import test from 'node:test';
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {trialHttp} from './rc50-journal.mjs';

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
