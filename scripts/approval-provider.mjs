// Non-root backend behind the systemd socket credential gate.
import {createServer} from 'node:net';
import {createHash,createPrivateKey} from 'node:crypto';
import {linkSync,unlinkSync,writeFileSync,constants as C,closeSync,chmodSync,fstatSync,lstatSync,openSync,readFileSync,realpathSync} from 'node:fs';
import {openProvider,enrollProvider} from '../lib/approval-provider.mjs';
import {sampleFence} from '../lib/provider-fence.mjs';
import {compact} from '../lib/authority-service.mjs';

const check=ok=>{if(!ok)throw Error('Invalid custody path')};
const audit=(event,id)=>console.log(JSON.stringify({event,id,at:Date.now()}));
const custody='/run/insight-custody';
const runtime='/run/insight-provider';
const socket=runtime+'/internal.sock';
const state='/var/lib/insight-provider';
function directory(path,uid){
 const st=lstatSync(path);
 check(realpathSync(path)===path&&st.isDirectory()&&st.uid===uid&&
  (uid===0?!(st.mode&0o022):(st.mode&0o7777)===0o700));
}
function publish(body){
 directory(runtime,process.getuid());
 const path=runtime+'/request.json',temp=path+'.new';
 check(body.length<=32768);
 const fd=openSync(temp,'wx',0o600);
 try{
  writeFileSync(fd,body);
  try{linkSync(temp,path)}catch(error){
   if(error.code!=='EEXIST')throw error;
   const existing=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
   try{
    const st=fstatSync(existing);
    check(st.uid===process.getuid()&&st.nlink===1&&st.isFile()&&(st.mode&0o7777)===0o600&&
     st.size===body.length&&readFileSync(existing).equals(body));
   }finally{closeSync(existing)}
  }
 }finally{closeSync(fd);unlinkSync(temp)}
}
function decision(){
 directory(custody,0);
 const path=custody+'/decision.json';
 let fd;
 try{fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK)}
 catch(error){if(error.code==='ENOENT')return undefined;throw error}
 try{
  const stat=fstatSync(fd);
  check(stat.isFile()&&stat.uid===0&&stat.nlink===1&&(stat.mode&0o7777)===0o640&&stat.size<=32768);
  const body=readFileSync(fd);
  const after=lstatSync(path);
  check(body.length===stat.size&&stat.dev===after.dev&&stat.ino===after.ino&&stat.ctimeMs===after.ctimeMs);
  return body;
 }finally{closeSync(fd)}
}
try{
 const uid=process.getuid(),creds=process.env.CREDENTIALS_DIRECTORY;
 const enrollment=process.argv.length===3&&process.argv[2]==='--enroll';
 check(process.platform==='linux'&&uid!==0&&(process.argv.length===2||enrollment)&&creds?.startsWith('/')&&realpathSync(creds)===creds);
 process.umask(0o077);
 if(!enrollment)directory(runtime,uid);
 directory(state,uid);
 check(!lstatSync(socket,{throwIfNoEntry:false}));
 const read=name=>readFileSync(creds+'/'+name);
 const options={policyBytes:read('policy'),bindings:compact(read('bindings')),
  key:createPrivateKey(read('coordinator')),path:state+'/issued.sqlite',
  readFence:()=>sampleFence(custody+'/fence.json'),readDecision:decision,publish};
 if(enrollment){
  enrollProvider(options);
  audit('enrolled');
 }else{
 const provider=openProvider(options);
 const server=createServer(client=>{
  client.on('error',()=>client.destroy());
  const limit=setTimeout(()=>client.destroy(),700);
  client.once('close',()=>clearTimeout(limit));
  let bytes=Buffer.alloc(0);
  client.on('data',function receive(part){
   if(bytes.length+part.length>32769)return client.destroy();
   bytes=Buffer.concat([bytes,part]);
   const lf=bytes.indexOf(10);
   if(lf<0)return;
   client.off('data',receive);
   if(lf!==bytes.length-1)return client.destroy();
   const raw=bytes.subarray(0,lf);
   const id=createHash('sha256').update(raw).digest('hex');
   try{
    const reply=provider.answer(raw);
    audit('answered',id);
    client.end(reply);
   }catch{audit('denied',id);client.destroy()}
  });
 });
 server.maxConnections=8;
 server.on('error',()=>{audit('listener-failure');process.exit(1)});
 server.listen(socket,()=>{chmodSync(socket,0o600);audit('listening')});
 process.once('SIGTERM',()=>server.close(()=>provider.close()));
 }
}catch{audit('startup-denied');process.exitCode=1}
