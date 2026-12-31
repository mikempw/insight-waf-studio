// Only isolatedModule supplies the supervisor's pinned transport.
// The client, question and A record are the fixed rc29-dns-lab fixture.
// No caller-controlled names, addresses, commands or retry policy.
import {execFile} from 'node:child_process';
import {lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';

const probe=String.raw`import errno,os,signal,socket,struct,time
def need(ok):
 if not ok: raise SystemExit(1)
def expired(*_):
 raise SystemExit(1)
signal.signal(signal.SIGALRM,expired)
signal.setitimer(signal.ITIMER_REAL,62)
source="198.18.77.2"
target=("198.18.77.6",53)
def isolated():
 need(os.path.samefile("/run/netns/st94client","/proc/self/ns/net"))
 need(sorted(name for _,name in socket.if_nameindex())==["eth0","lo"])
 with open("/sys/class/net/eth0/address","rt",encoding="ascii") as f:
  need(f.read(32).strip()=="02:00:00:94:01:02")
isolated()
name=b"\x02qa\x07example\x07invalid\x00"
question=name+b"\x00\x01\x00\x01"
answer=socket.inet_aton("198.18.77.3")
started=time.monotonic()
startup=started+18
deadline=started+60
def validate(packet,ident):
 need(12<=len(packet)<=512)
 number,flags,q,a,ns,ar=struct.unpack("!HHHHHH",packet[:12])
 # Standard, complete, successful response. Accept AA, RD and RA flags.
 need(number==ident and flags & ~0x0580==0x8000 and (q,a,ns,ar)==(1,1,0,0))
 need(packet[12:12+len(question)]==question)
 record=packet[12+len(question):]
 owner=b"\xc0\x0c" if record.startswith(b"\xc0\x0c") else name
 need(record.startswith(owner) and len(record)==len(owner)+14)
 kind,cls,ttl,size=struct.unpack("!HHIH",record[len(owner):-4])
 need((kind,cls,size)==(1,1,4) and ttl<=2147483647 and record[-4:]==answer)
def budget(sock,until):
 left=until-time.monotonic()
 need(left>0)
 sock.settimeout(left)
def exact(sock,count,until):
 data=b""
 while len(data)<count:
  budget(sock,until)
  piece=sock.recv(count-len(data))
  need(piece)
  data+=piece
 return data
def unavailable(exc,until):
 # Only remote refusal, missing neighbor, or a real receive/connect timeout.
 # An invalid bind, missing route or premature local error is never silence.
 if isinstance(exc,socket.timeout):
  need(time.monotonic()>=until-0.01)
 else:
  need(exc.errno in (errno.ECONNREFUSED,errno.EHOSTUNREACH))
def sample(kind,ident,until):
 query=struct.pack("!HHHHHH",ident,0x0100,1,0,0,0)+question
 with socket.socket(socket.AF_INET,kind) as sock:
  sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"eth0\x00")
  sock.bind((source,0))
  local=sock.getsockname()
  need(local[0]==source and 0<local[1]<65536)
  budget(sock,until)
  if kind==socket.SOCK_STREAM:
   try: sock.connect(target)
   except OSError as exc:
    unavailable(exc,until)
    return False
   # A connected TCP port is not a silent listener, even if it sends no DNS.
   need(phase=="ACTIVE" and sock.getpeername()==target and sock.getsockname()==local)
   budget(sock,until)
   sock.sendall(struct.pack("!H",len(query))+query)
   length=struct.unpack("!H",exact(sock,2,until))[0]
   need(12<=length<=512)
   packet=exact(sock,length,until)
  else:
   sock.connect(target)
   need(sock.getpeername()==target and sock.getsockname()==local)
   budget(sock,until)
   need(sock.send(query)==len(query))
   budget(sock,until)
   try: packet,peer=sock.recvfrom(513)
   except OSError as exc:
    unavailable(exc,until)
    return False
   need(phase=="ACTIVE" and peer==target)
  validate(packet,ident)
  need(time.monotonic()<until)
  return True
need(phase in ("ACTIVE","BEFORE","AFTER"))
active=phase=="ACTIVE"
samples=""
ident=int.from_bytes(os.urandom(2),"big")
for _ in range(8 if active else 2):
 for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
  while True:
   ident=(ident+1)%65536
   first=active and not samples
   until=min(time.monotonic()+2.5,startup if first else deadline)
   success=sample(kind,ident,until)
   need(time.monotonic()<deadline)
   if not active:
    need(not success and time.monotonic()<until+0.25)
    break
   if success:
    samples+="A"
    break
   # A listener can need time to start. Never retry a malformed answer
   # or drop a failed sample once the first UDP answer has arrived.
   need(first and time.monotonic()+0.5<startup)
   time.sleep(0.5)
isolated()
need(time.monotonic()<deadline)
print(samples if active else "SILENT",end="")
`;

const fail=()=>{throw Error('LISTENER_DNS_UNCONFIRMED')};
function identity(socket){
 const st=lstatSync(socket);
 if(realpathSync(socket)!==socket||!st.isSocket()||st.uid!==process.getuid()||(st.mode&0o077))fail();
 return [st.dev,st.ino];
}

export async function listenerSamples(client,phase){
 try{
  if(arguments.length!==2||!['BEFORE','ACTIVE','AFTER'].includes(phase)||
   !Array.isArray(client)||typeof client[8]!=='string')fail();
  const host=client[8].slice(5),socket=client[4];
  const pinned=['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host];
  if(!same(client,pinned)||!isIPv4(host)||typeof socket!=='string'||!/^\/[A-Za-z0-9_./-]+$/.test(socket))fail();
  const original=identity(socket);
  const samples=await new Promise((resolve,reject)=>{
   const child=execFile('/usr/bin/ssh',[...pinned,'ip netns exec st94client python3 -I -S -B -'],
    {timeout:68000,killSignal:'SIGKILL',maxBuffer:1024,encoding:'utf8',shell:false},
    (error,stdout,stderr)=>error||stderr?reject():resolve(stdout));
   child.stdin.on('error',reject);
   child.stdin.end('phase='+JSON.stringify(phase)+'\n'+probe);
  });
  if(samples!==(phase==='ACTIVE'?'A'.repeat(16):'SILENT')||
   !same(client,pinned)||!same(identity(socket),original))fail();
  return samples;
 }catch{fail()}
}
