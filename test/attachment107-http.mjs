// Only isolatedModule supplies the supervisor's pinned hypervisor transport.
// The destination is the fixed qa_vip on the isolated benchmark network.
import {execFile} from 'node:child_process';
import {lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';

const probe=String.raw`import errno,http.client,signal,time
def expired(*_):
 raise TimeoutError()
signal.signal(signal.SIGALRM,expired)
deadline=time.monotonic()+20
samples=""
while len(samples)<16:
 c=http.client.HTTPConnection("198.18.77.3",80,timeout=2.5)
 response=None
 started=time.monotonic()
 try:
  signal.setitimer(signal.ITIMER_REAL,2.5)
  try:
   c.connect()
  except OSError as error:
   # The listener can take time to become reachable. Once the first
   # connection succeeds no sample is retried or dropped.
   if samples or not (isinstance(error,TimeoutError) or error.errno in
    (errno.ECONNREFUSED,errno.ECONNRESET,errno.ENETUNREACH,errno.EHOSTUNREACH)):
    raise SystemExit(1)
   signal.setitimer(signal.ITIMER_REAL,0)
   if time.monotonic()+0.5>=deadline: raise SystemExit(1)
   time.sleep(0.5)
   continue
  if not samples and time.monotonic()>=deadline: raise SystemExit(1)
  c.putrequest("GET","/",skip_accept_encoding=True)
  c.putheader("Connection","close")
  c.endheaders()
  response=c.getresponse()
  body=response.read(8)
  if (response.status!=200 or body!=b"A" or not response.isclosed() or
      response.length not in (None,0) or time.monotonic()-started>=2.5):
   raise SystemExit(1)
  samples+="A"
 finally:
  signal.setitimer(signal.ITIMER_REAL,0)
  if response is not None: response.close()
  c.close()
print(samples,end="")
`;

const fail=()=>{throw Error('ATTACHMENT_HTTP_UNCONFIRMED')};
function identity(socket){
 const st=lstatSync(socket);
 if(realpathSync(socket)!==socket||!st.isSocket()||st.uid!==process.getuid()||(st.mode&0o077))fail();
 return [st.dev,st.ino];
}

export async function attachmentSamples(client){
 try{
  if(arguments.length!==1||!Array.isArray(client)||typeof client[8]!=='string')fail();
  const host=client[8].slice(5),socket=client[4];
  const pinned=['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host];
  if(!same(client,pinned)||!isIPv4(host)||typeof socket!=='string'||!/^\/[A-Za-z0-9_./-]+$/.test(socket))fail();
  const original=identity(socket);
  const samples=await new Promise((resolve,reject)=>{
   const child=execFile('/usr/bin/ssh',[...pinned,'ip netns exec st94client python3 -'],
    {timeout:65000,killSignal:'SIGKILL',maxBuffer:1024,encoding:'utf8',shell:false},
    (error,stdout,stderr)=>error||stderr?reject():resolve(stdout));
   child.stdin.on('error',reject);
   child.stdin.end(probe);
  });
  if(samples!=='A'.repeat(16)||!same(client,pinned)||!same(identity(socket),original))fail();
  return samples;
 }catch{fail()}
}
