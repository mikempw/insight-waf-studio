// Match scripts/studio-plans.mjs. Each new connection has one total deadline,
// including connect, headers and body. Never retry or discard a sample.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
// Diagnostic mode only reports numerical timings for failed synthetic calls.
// No socket duplication, packet capture or additional network requests.
export function httpProgram(timing=false){
 return String.raw`import http.client,signal,time
timing=${timing===true?'True':'False'}
if timing:
 import socket,struct,sys
 def counters(sock):
  if sock is not None and hasattr(socket,'TCP_INFO'):
   try:
    # Linux tcp_info offsets for unacked, total_retrans and bytes_received.
    info=sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,136)
    if len(info)>=136:
     return struct.unpack_from('=I',info,24)[0],struct.unpack_from('=I',info,100)[0],struct.unpack_from('=Q',info,128)[0]
   except OSError:
    pass
  return -1,-1,-1
def expired(*_):
 raise TimeoutError()
signal.signal(signal.SIGALRM,expired)
for index in range(16):
 c=http.client.HTTPConnection('198.18.77.3',80,timeout=2.5)
 connected=sent=headers=-1
 started=time.monotonic()
 phase='CONNECT'
 code='UNKNOWN'
 try:
  signal.setitimer(signal.ITIMER_REAL,2.5)
  c.connect()
  phase='SEND'
  if timing: connected=int((time.monotonic()-started)*1000000)
  headers={'Connection':'close'}
  if timing: headers.update({'X-Studio-Sample':str(index+1),'X-Studio-Start':str(int(started*1000000))})
  c.request('GET','/',headers=headers)
  phase='RESPONSE'
  if timing: sent=int((time.monotonic()-started)*1000000)
  r=c.getresponse()
  phase='BODY'
  if timing: headers=int((time.monotonic()-started)*1000000)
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
  if timing and (elapsed>=2.5 or code not in ('A','B')):
   print('ST94TIME',index+1,connected,sent,headers,*counters(c.sock),file=sys.stderr)
  c.close()
 if elapsed>=2.5: code='TIMEOUT'
 print(code,phase,int(elapsed*1000))
`;
}
export const wizardHttpProgram=httpProgram();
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
 const timing=process.env.STUDIO_TRIAL_HTTP_TIMING==='1';
 const r=spawnSync('/usr/bin/ssh',[...args,'ip netns exec st94client python3 -'],{input:timing?httpProgram(true):wizardHttpProgram,encoding:'utf8',stdio:['pipe','pipe',timing?'pipe':'ignore'],timeout:45000,maxBuffer:4096});
 assert.equal(r.status,0);
 // Never forward SSH diagnostics or add timing data to the trial journal.
 if(timing)for(const line of r.stderr.split('\n')){
  if(!/^ST94TIME (?:[1-9]|1[0-6])(?: (?:-1|\d{1,20})){6}$/.test(line))continue;
  const [,sample,connectedUs,sentUs,headersUs,unacked,totalRetrans,bytesReceived]=line.split(' ').map(Number);
  console.error('Synthetic HTTP timing',{sample,connectedUs,sentUs,headersUs,unacked,totalRetrans,bytesReceived});
 }
 return parseHttpSamples(r.stdout,stage);
}
