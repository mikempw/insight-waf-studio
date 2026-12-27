// Match scripts/studio-plans.mjs. Each new connection has one total deadline,
// including connect, headers and body. Never retry or discard a sample.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
export const wizardHttpProgram=String.raw`import http.client,signal,time
def expired(*_):
 raise TimeoutError()
signal.signal(signal.SIGALRM,expired)
for _ in range(16):
 c=http.client.HTTPConnection('198.18.77.3',80,timeout=2.5)
 started=time.monotonic()
 phase='CONNECT'
 code='UNKNOWN'
 try:
  signal.setitimer(signal.ITIMER_REAL,2.5)
  c.connect()
  phase='SEND'
  c.request('GET','/',headers={'Connection':'close'})
  phase='RESPONSE'
  r=c.getresponse()
  phase='BODY'
  body=r.read(8)
  if r.status!=200: code='STATUS'
  elif body not in (b'A',b'B') or not r.isclosed(): code='CONTENT'
  else: code=body.decode()
 except TimeoutError: code='TIMEOUT'
 except ConnectionResetError: code='RESET'
 except ConnectionRefusedError: code='REFUSED'
 except http.client.HTTPException: code='HTTP'
 except OSError: code='IO'
 finally:
  signal.setitimer(signal.ITIMER_REAL,0)
  elapsed=time.monotonic()-started
  c.close()
 if elapsed>=2.5: code='TIMEOUT'
 print(code,phase,int(elapsed*1000))
`;
export function parseHttpSamples(text,stage){
 const rows=text.trim().split('\n');
 assert.equal(rows.length,16);
 const samples=rows.map((row,i)=>{
  const [code,phase,ms,...extra]=row.split(' ');
  assert.ok(/^(A|B|STATUS|CONTENT|TIMEOUT|RESET|REFUSED|HTTP|IO)$/.test(code)&&
   /^(CONNECT|SEND|RESPONSE|BODY)$/.test(phase)&&/^\d{1,8}$/.test(ms)&&!extra.length);
  if((code==='A'||code==='B')&&phase==='BODY'&&+ms<2500)return code;
  stage('sample-'+(i+1)+'-'+code+'-'+phase+'-'+ms);
  return '?';
 });
 return samples.join('');
}
export function wizardHttp(args,stage){
 const r=spawnSync('/usr/bin/ssh',[...args,'ip netns exec st94client python3 -'],{input:wizardHttpProgram,encoding:'utf8',stdio:['pipe','pipe','ignore'],timeout:45000,maxBuffer:4096});
 assert.equal(r.status,0);
 return parseHttpSamples(r.stdout,stage);
}
