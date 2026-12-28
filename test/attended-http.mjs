// Match scripts/studio-plans.mjs. Each new connection has one total deadline,
// including connect, headers and body. Never retry or discard a sample.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
// Diagnostic mode only reports numerical timings for failed synthetic calls.
// No socket duplication, packet capture or additional network requests.
export function httpProgram(timing=false,measure=false){
 assert.equal(typeof timing,'boolean');
 assert.equal(typeof measure,'boolean');
 return String.raw`import http.client,signal,time
timing=${timing===true?'True':'False'}
measure=${timing||measure?'True':'False'}
if measure:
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
 connected=sent=headersUs=-1
 response=transport=None
 started=time.monotonic()
 phase='CONNECT'
 code='UNKNOWN'
 try:
  signal.setitimer(signal.ITIMER_REAL,2.5)
  c.connect()
  phase='SEND'
  if measure:
   connected=int((time.monotonic()-started)*1000000)
   # A close-delimited response can detach the socket from HTTPConnection
   # before a body timeout. Keep the original reference, never a second fd.
   transport=c.sock
  headers={'Connection':'close'}
  if timing: headers.update({'X-Studio-Sample':str(index+1),'X-Studio-Start':str(int(started*1000000))})
  # Match the controller's GET. HTTPConnection.request silently adds
  # Accept-Encoding: identity which can change origin and cache behavior.
  c.putrequest('GET','/',skip_accept_encoding=True)
  for key,value in headers.items(): c.putheader(key,value)
  c.endheaders()
  phase='RESPONSE'
  if measure: sent=int((time.monotonic()-started)*1000000)
  response=c.getresponse()
  phase='BODY'
  if measure: headersUs=int((time.monotonic()-started)*1000000)
  body=response.read(8)
  if response.status!=200: code='STATUS'
  elif body not in (b'A',b'B') or not response.isclosed() or response.length not in (None,0): code='CONTENT'
  else: code=body.decode()
 except TimeoutError: code='TIMEOUT'
 except ConnectionResetError: code='RESET'
 except ConnectionRefusedError: code='REFUSED'
 except http.client.HTTPException: code='HTTP'
 except OSError: code='IO'
 finally:
  signal.setitimer(signal.ITIMER_REAL,0)
  elapsed=time.monotonic()-started
  if measure and (elapsed>=2.5 or code not in ('A','B')):
   print('ST94TIME',index+1,connected,sent,headersUs,*counters(transport),file=sys.stderr)
  if response is not None: response.close()
  c.close()
 if elapsed>=2.5: code='TIMEOUT'
 print(code,phase,int(elapsed*1000))
`;
}
export const wizardHttpProgram=httpProgram();
export function parseHttpSamples(text,stage,report=()=>{}){
 const rows=text.trim().split(/\r?\n/);
 assert.equal(rows.length,16);
 const failures=[];
 const samples=rows.map((row,i)=>{
  const [code,phase,ms,...extra]=row.split(' ');
  assert.ok(/^(A|B|STATUS|CONTENT|TIMEOUT|RESET|REFUSED|HTTP|IO)$/.test(code)&&
   /^(CONNECT|SEND|RESPONSE|BODY)$/.test(phase)&&/^\d{1,8}$/.test(ms)&&!extra.length);
  if((code==='A'||code==='B')&&phase==='BODY'&&+ms<2500)return code;
  failures.push('sample-'+(i+1)+'-'+code+'-'+phase+'-'+ms);
  return '?';
 });
 // Record every failed sample before a journal error could end the trial.
 // This channel is independent of the optional origin queue.
 for(const failure of failures)report(failure);
 for(const failure of failures)stage(failure);
 return samples.join('');
}
// Only accept the seven numeric fields. Never forward SSH diagnostics or
// request headers, or add timing data to the trial journal.
export function parseHttpTimings(text){
 const timings=[];
 for(const line of text.split(/\r?\n/)){
  if(!/^ST94TIME (?:[1-9]|1[0-6])(?: (?:-1|\d{1,20})){6}$/.test(line))continue;
  const [,sample,connectedUs,sentUs,headersUs,unacked,totalRetrans,bytesReceived]=line.split(' ').map(Number);
  timings.push({sample,connectedUs,sentUs,headersUs,unacked,totalRetrans,bytesReceived});
 }
 return timings;
}
// In a paired control the caller chooses false then true, once each.
// With diagnostics enabled, collect client counters in both halves but
// send X-Studio headers only on the explicitly traced half.
export function wizardHttp(args,stage,timing=process.env.STUDIO_TRIAL_HTTP_TIMING==='1'){
 assert.equal(typeof timing,'boolean');
 const measure=timing||process.env.STUDIO_TRIAL_HTTP_TIMING==='1';
 const r=spawnSync('/usr/bin/ssh',[...args,'ip netns exec st94client python3 -'],{input:measure?httpProgram(timing,true):wizardHttpProgram,encoding:'utf8',stdio:['pipe','pipe',measure?'pipe':'ignore'],timeout:45000,maxBuffer:4096});
 assert.equal(r.status,0);
 if(measure)for(const sample of parseHttpTimings(r.stderr))console.error('Synthetic HTTP timing',{...sample,traced:timing?1:0});
 return parseHttpSamples(r.stdout,stage,label=>console.error('Synthetic HTTP failure',label));
}
