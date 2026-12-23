// Fixed RC65 relay. The controller verifies the signed envelope independently.
import {createServer,isIP} from 'node:net';
import {connect,createSecureContext} from 'node:tls';
import {createHash} from 'node:crypto';
import {chmodSync,chownSync,lstatSync,realpathSync,readFileSync} from 'node:fs';

const requireSafe=value=>{if(!value)throw Error('Authority proxy refused input')};
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const preparations=new Set(['prepare','prepareReview']);
const actions=new Set(['preflight',...preparations,'attest','check','decide','archive','retrieve','window','review']);
function parse(bytes){
 const data=JSON.parse(bytes.toString('utf8'));
 requireSafe(Buffer.from(JSON.stringify(data)).equals(bytes));
 return data;
}
function validate(message){
 requireSafe(Array.isArray(message)&&message.length===5);
 const [domain,action,nonce,policy,data]=message;
 requireSafe(domain==='rc65/disposition'&&actions.has(action)&&
  typeof nonce==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(nonce)&&
  typeof policy==='string'&&/^[a-f0-9]{64}$/.test(policy)&&data&&typeof data==='object'&&!Array.isArray(data));
}

export function proxyServer({host,port,serverSha256,ca,cert,key}){
 requireSafe(typeof host==='string'&&host.length<=253&&!isIP(host)&&
  host.split('.').every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))&&
  Number.isInteger(port)&&port>0&&port<=65535&&
  typeof serverSha256==='string'&&/^[a-f0-9]{64}$/.test(serverSha256));
 const secureContext=createSecureContext({ca,cert,key,minVersion:'TLSv1.3'});
 const server=createServer(local=>{
  let remote,request=Buffer.alloc(0),reply=Buffer.alloc(0);
  function abort(){
   remote?.destroy();
   local.destroy();
  }
  const deadline=setTimeout(abort,3200);
  local.on('error',abort);
  local.on('close',()=>{clearTimeout(deadline);remote?.destroy()});
  local.on('data',part=>{
   try{
    requireSafe(!remote&&request.length+part.length<=32769);
    request=Buffer.concat([request,part]);
    const lf=request.indexOf(10);
    if(lf===-1)return;
    requireSafe(lf===request.length-1);
    const message=parse(request.subarray(0,lf));
    validate(message);
    remote=connect({host,port,servername:host,secureContext,rejectUnauthorized:true},()=>{
     const peer=remote.getPeerX509Certificate();
     if(local.destroyed||!remote.authorized||remote.getProtocol()!=='TLSv1.3'||
        !peer||peer.checkHost(host,{subject:'never',wildcards:false})!==host||
        hash(peer.raw)!==serverSha256)return abort();
     remote.write(request);
    });
    remote.on('error',abort);
    remote.on('data',chunk=>{
     if(reply.length+chunk.length>32768)return abort();
     reply=Buffer.concat([reply,chunk]);
    });
    remote.on('end',()=>{
     try{
      const envelope=parse(reply);
      requireSafe(Object.keys(envelope).length===2&&Object.hasOwn(envelope,'body')&&
       typeof envelope.signature==='string'&&/^[a-f0-9]{128}$/.test(envelope.signature));
      if(preparations.has(message[1]))requireSafe(envelope.body==='WAITING'||envelope.body==='READY');
      local.end(reply);
     }catch{abort()}
    });
   }catch{abort()}
  });
 });
 server.maxConnections=32;
 return server;
}

function directory(path){
 const st=lstatSync(path);
 requireSafe(st.uid===0&&st.isDirectory()&&!(st.mode&0o022)&&realpathSync(path)===path);
}
export async function start(configDir,runDir){
 requireSafe(process.platform==='linux'&&process.getuid()===0&&process.geteuid()===0);
 process.umask(0o077);
 directory(configDir);
 directory(runDir);
 function read(name){
  const path=configDir+'/'+name,st=lstatSync(path);
  requireSafe(st.isFile()&&st.nlink===1&&st.uid===0&&!(st.mode&0o077)&&st.size>0&&st.size<=65536);
  return readFileSync(path);
 }
 const settings=parse(Buffer.from(read('proxy.json').toString('utf8').trimEnd()));
 requireSafe(Object.keys(settings).sort().join(',')==='controllerGroup,host,port,proxyGroup,proxyUser,serverSha256');
 const {controllerGroup,proxyUser,proxyGroup}=settings;
 for(const id of [controllerGroup,proxyUser,proxyGroup])requireSafe(Number.isInteger(id)&&id>0&&id<2147483647);
 requireSafe(controllerGroup!==proxyGroup);
 const server=proxyServer({...settings,ca:read('proxy-ca.pem'),cert:read('proxy-cert.pem'),key:read('proxy-key.pem')});
 const socket=runDir+'/disposition.sock';
 // Refuse existing paths, including stale sockets. Only the supervisor removes these.
 requireSafe(!lstatSync(socket,{throwIfNoEntry:false}));
 await new Promise((resolve,reject)=>{
  server.once('error',reject);
  server.listen(socket,()=>{
   try{
    chownSync(socket,0,controllerGroup);
    chmodSync(socket,0o660);
    process.setgroups([]);
    process.setgid(proxyGroup);
    process.setuid(proxyUser);
    requireSafe(process.geteuid()===proxyUser&&process.getegid()===proxyGroup&&
      process.getgroups().every(group=>group===proxyGroup));
    server.removeListener('error',reject);
    resolve();
   }catch(error){server.close();reject(error)}
  });
 });
 return server;
}
if(import.meta.main){
 try{
  requireSafe(process.argv.length===2);
  const server=await start('/etc/insight-studio','/run/insight-studio');
  server.on('error',()=>process.exit(1));
  process.on('SIGTERM',()=>server.close());
 }catch{
  console.error('Authority proxy failed startup checks');
  process.exit(1);
 }
}
