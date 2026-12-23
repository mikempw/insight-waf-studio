// Run on the independent authority host only, using systemd credentials.
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {createPrivateKey} from 'node:crypto';
import {connect,isIP} from 'node:net';
import {openArchive} from '../lib/authority-archive.mjs';
import {checkPolicyFile} from '../lib/disposition-broker.mjs';
import {compact,createDispatcher,authorityServer} from '../lib/authority-service.mjs';
import {exactFields} from '../lib/incident-review.mjs';

const audit=(event,id,action)=>process.stdout.write(JSON.stringify({time:new Date().toISOString(),event,id,action})+'\n');
const check=ok=>{if(!ok)throw Error('Invalid authority installation')};
const parent='/run/insight-approvals';
const path=parent+'/provider.sock';
function providerClient(hash){
 return (action,data,nonce)=>new Promise((resolve,reject)=>{
  for(const file of [parent,path]){
   const st=lstatSync(file);
   check(st.uid===0&&realpathSync(file)===file&&
    (file===path?st.isSocket()&&!(st.mode&7):st.isDirectory()&&!(st.mode&0o022)));
  }
  const input=Buffer.from(JSON.stringify(['rc75/provider',action,nonce??null,hash,data])+'\n');
  check(input.length<=32769);
  const socket=connect(path);
  const timer=setTimeout(()=>socket.destroy(new Error('Timeout')),850);
  let response=Buffer.alloc(0);
  socket.once('connect',()=>socket.write(input));
  socket.on('data',part=>{
   if(response.length+part.length>32768)return socket.destroy(new Error('Oversize'));
   response=Buffer.concat([response,part]);
  });
  socket.once('end',()=>{
   try{resolve(compact(response))}catch{reject(Error('Invalid approval'))}
   socket.destroy();
  });
  socket.once('error',reject);
  socket.once('close',()=>{clearTimeout(timer);reject(Error('Closed'))});
 });
}
try{
 check(process.platform==='linux'&&process.getuid()!==0&&process.argv.length===2);
 const dir=process.env.CREDENTIALS_DIRECTORY;
 check(dir?.startsWith('/')&&realpathSync(dir)===dir);
 const read=name=>readFileSync(dir+'/'+name);
 const raw=read('policy'),{sha256}=checkPolicyFile(raw);
 const policy=JSON.parse(raw);
 const cfg=compact(read('listen'));
 check(exactFields(cfg,['address','port','clientSha256'])&&typeof cfg.address==='string'&&isIP(cfg.address)&&
  cfg.address!=='0.0.0.0'&&cfg.address!=='::'&&Number.isInteger(cfg.port)&&cfg.port>=1024&&cfg.port<=65535);
 const archive=openArchive('/var/lib/insight-authority',policy);
 archive.exists();
 const dispatch=createDispatcher({policy,key:createPrivateKey(read('broker')),archive,provider:providerClient(sha256)});
 const server=authorityServer({ca:read('ca'),cert:read('cert'),key:read('key'),clientSha256:cfg.clientSha256},dispatch,audit);
 server.on('error',()=>{audit('listener-failure');process.exit(1)});
 server.listen(cfg.port,cfg.address,()=>audit('listening'));
}catch{audit('startup-denied');process.exitCode=1}
