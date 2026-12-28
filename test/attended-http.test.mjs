import test from 'node:test';
import assert from 'node:assert/strict';
import childProcess,{spawnSync} from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {httpProgram,parseHttpSamples,parseHttpTimings,wizardHttp} from './attended-http.mjs';

test('all sixteen wizard probes must have a complete known response before the deadline',()=>{
 const good=Array(16).fill('A BODY 2499');
 const parse=x=>parseHttpSamples(x.join('\n'),()=>{});
 assert.equal(parse(good),'A'.repeat(16));
 for(const line of ['A BODY 2500','RESET CONNECT 8','TIMEOUT RESPONSE 2500','CONTENT BODY 8','A SEND 6'])
  assert.equal(parse([line,...good.slice(1)]),'?'+'A'.repeat(15));
 assert.equal(parse(['B BODY 9',...good.slice(1)]),'B'+'A'.repeat(15));
 for(const bad of [good.slice(1),[...good,good[0]],['unexpected',...good.slice(1)]])assert.throws(()=>parse(bad));
});

const runPython=(input,args=[])=>{
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-I','-B','-S','-',...args],{
  input,encoding:'utf8',timeout:5000
 });
 assert.equal(result.status,0,result.stderr||result.error?.message);
 return result;
};

test('paired controls preserve each independent failure and the single-probe default',t=>{
 const previous=process.env.STUDIO_TRIAL_HTTP_TIMING;
 const requests=[],log=[],failed=[];
 const stage=label=>failed.push(label);
 const intercept=t.mock.method(childProcess,'spawnSync',(_cmd,_args,opts)=>{
  requests.push(opts);
  const samples=Array(16).fill('A BODY 4');
  samples[1]='TIMEOUT RESPONSE 2500';
  return {status:0,stdout:samples.join('\n'),stderr:'ST94TIME 2 611 659 -1 0 0 0\n'};
 });
 const output=t.mock.method(console,'error',(...args)=>log.push(args));
 try{
  syncBuiltinESMExports();
  assert.equal(spawnSync,intercept);
  process.env.STUDIO_TRIAL_HTTP_TIMING='1';
  for(const traced of [false,true])assert.equal(wizardHttp([],stage,traced),'A?'+'A'.repeat(14));
  assert.deepEqual(requests.map(o=>o.input),[httpProgram(false,true),httpProgram(true)]);
  assert.deepEqual(failed,['sample-2-TIMEOUT-RESPONSE-2500','sample-2-TIMEOUT-RESPONSE-2500']);
  assert.deepEqual(log.filter(([label])=>label==='Synthetic HTTP timing').map(([,data])=>data),
   [0,1].map(traced=>({sample:2,connectedUs:611,sentUs:659,headersUs:-1,unacked:0,totalRetrans:0,bytesReceived:0,traced})));
  wizardHttp([],stage);
  delete process.env.STUDIO_TRIAL_HTTP_TIMING;
  wizardHttp([],stage);
  assert.deepEqual(requests.map(o=>o.input),[httpProgram(false,true),httpProgram(true),httpProgram(true),httpProgram()]);
  assert.deepEqual(requests.map(o=>o.stdio[2]),['pipe','pipe','pipe','ignore']);
  assert.ok(requests.every(o=>o.timeout===45000));
  for(const bad of ['false',0,null,{}])assert.throws(()=>wizardHttp([],stage,bad));
  assert.equal(requests.length,4);
 }finally{
  if(previous===undefined)delete process.env.STUDIO_TRIAL_HTTP_TIMING;
  else process.env.STUDIO_TRIAL_HTTP_TIMING=previous;
  output.mock.restore();
  intercept.mock.restore();
  syncBuiltinESMExports();
 }
});

test('a stalled synthetic request reports numeric timings at every phase, with exactly one deadline per request',()=>{
 // Replace all connections and the clock before executing the exact client.
 // Neither platform needs access to sockets, namespaces or a real alarm.
 function run(timing,measure=false,partial=false){
  return runPython(String.raw`import http.client,signal,socket,struct,time
socket.TCP_INFO=11
signal.SIGALRM=1
signal.ITIMER_REAL=2
alarms=[]
connections=[]
now=128
time.monotonic=lambda:now
def install(sig,handler):
 global alarm
 alarm=handler
signal.signal=install
signal.setitimer=lambda timer,secs:alarms.append((timer,secs))
def step(n,phase):
 global now
 now+=1/1024
 if n==phase:
  now=begin+2.5
  alarm()
class Transport:
 def getsockopt(self,level,opt,length):
  assert (level,opt,length)==(socket.IPPROTO_TCP,socket.TCP_INFO,136)
  data=bytearray(length)
  struct.pack_into('=Q',data,128,88 if n>=4 else 0)
  return data
class Response:
 status=200
 length=${partial?1:0}
 def read(self,size):
  global now
  assert size==8
  step(n,4)
  if n==5:now=begin+2.5
  return b'A'
 def isclosed(self):return True
 def close(self):connections[-1].append('response closed')
class Connection:
 def __init__(self,host,port,timeout):
  global n,begin
  assert (host,port,timeout)==('198.18.77.3',80,2.5)
  connections.append([])
  n=len(connections)
  begin=now
  self.sock=None
 def connect(self):
  connections[-1].append('connect')
  step(n,1)
  self.sock=Transport()
 def putrequest(self,method,path,skip_accept_encoding):
  assert (method,path,skip_accept_encoding)==('GET','/',True)
  self.headers={}
 def putheader(self,key,value):
  assert key not in self.headers
  self.headers[key]=value
 def endheaders(self):
  headers=self.headers
  expected={'Connection':'close'}
  if timing:expected.update({'X-Studio-Sample':str(n),'X-Studio-Start':str(int(begin*1000000))})
  assert headers==expected
  connections[-1].append('request')
  step(n,2)
 def getresponse(self):
  connections[-1].append('response')
  step(n,3)
  self.sock=None
  return Response()
 def close(self):connections[-1].append('closed')
http.client.HTTPConnection=Connection
${httpProgram(timing,measure)}
assert alarms==[(2,2.5),(2,0)]*16
assert len(connections)==16
for sample,events in enumerate(connections,1):
 assert events==['connect','request','response','response closed'][:sample]+['closed']
`);
 }
 const incomplete=run(false,false,true);
 assert.equal(incomplete.stdout.split('\n').filter(s=>s.startsWith('CONTENT BODY ')).length,11);
 const normal=run(false),untraced=run(false,true),diagnostic=run(true);
 assert.equal(normal.stdout,diagnostic.stdout);
 assert.equal(normal.stderr,'');
 assert.equal(untraced.stdout,diagnostic.stdout);
 assert.equal(untraced.stderr,diagnostic.stderr);
 const stages=[],printed=[];
 const samples=parseHttpSamples(diagnostic.stdout,x=>stages.push(x),x=>printed.push(x));
 assert.equal(samples,'?????'+'A'.repeat(11));
 assert.deepEqual(stages,['CONNECT','SEND','RESPONSE','BODY','BODY'].map((p,i)=>'sample-'+(i+1)+'-TIMEOUT-'+p+'-2500'));
 assert.deepEqual(printed,stages);
 const all=[];
 assert.throws(()=>parseHttpSamples(normal.stdout,()=>{throw Error('journal')},x=>all.push(x)),/journal/);
 assert.deepEqual(all,stages);
 const timings=parseHttpTimings(diagnostic.stderr);
 assert.deepEqual(timings.map(t=>[t.sample,t.connectedUs,t.sentUs,t.headersUs,t.unacked,t.totalRetrans,t.bytesReceived]),[
  [1,-1,-1,-1,-1,-1,-1],[2,976,-1,-1,0,0,0],[3,976,1953,-1,0,0,0],
  [4,976,1953,2929,0,0,88],[5,976,1953,2929,0,0,88]
 ]);
 assert.doesNotMatch(diagnostic.stderr,/Connection|X-Studio|close/);
 assert.deepEqual(parseHttpTimings('SSH text\nST94TIME 17 1 2 3 4 5 6\nST94TIME 2 1 2 {headers} 4 5 6\nST94TIME 2 1 2 3 4 5 6 trailing'),[]);
});

test('origin completes while trace output is blocked, full or unavailable',()=>{
 // Extract only the embedded HTTP backend and stop before listener setup.
 // No guard configuration code runs and no ports are opened.
 runPython(String.raw`import ast,io,pathlib,queue,sys,threading,types
tree=ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding='utf8'))
source=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and n.targets[0].id=='backend')
prefix,marker,_=source.partition('threading.Thread(target=drain,daemon=True).start()')
assert marker
ns={}
exec(prefix,ns)
q=ns['traces']
assert q.maxsize==128
ns['time']=types.SimpleNamespace(monotonic=lambda:10)
entered=threading.Event()
release=threading.Event()
written=[]
def sink(fd,data):
 assert fd==2
 written.append(data)
 entered.set()
 release.wait()
 raise BrokenPipeError()
ns['os']=types.SimpleNamespace(write=sink)
exec(marker,ns)

def get(headers):
 handler=object.__new__(ns['Origin'])
 handler.headers=headers
 handler.wfile=io.BytesIO()
 handler.server=types.SimpleNamespace(label=b'A')
 replies=[]
 handler.send_response=lambda code:replies.append(code)
 handler.send_header=lambda k,v:replies.append((k,v))
 handler.end_headers=lambda:replies.append('end')
 handler.do_GET()
 assert replies==[200,('Content-Length','1'),'end'] and handler.wfile.getvalue()==b'A'
for sample in ['','0','17','x','123']:
 get({'X-Studio-Sample':sample,'X-Studio-Start':'9999500'})
get({})
get({'Connection':'close'})
get({'Connection':'close','X-Studio-Sample':'16'})
get({'Connection':'close','X-Studio-Start':'9999500'})
assert not entered.is_set() and q.empty()
headers={'X-Studio-Sample':'16','X-Studio-Start':'9999500'}
get(headers)
assert entered.wait(1)
get({'Connection':'close'})
assert q.qsize()==1
for _ in range(q.maxsize):get(headers)
assert q.full() and written==[b'ST94ORIGIN 16 500 received\n']
release.set()
q.join()
assert len(written)==129 and written[1]==b'ST94ORIGIN 16 500 sent\n'
get({'Connection':'close'})
assert q.empty()
get(headers)
q.join()
assert len(written)==131
`,[fileURLToPath(new URL('rc94-isolate.py',import.meta.url))]);
});
