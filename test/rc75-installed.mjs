// Disposable container only. No external network or live policy.
import {readFileSync,writeFileSync,mkdirSync,chmodSync,chownSync,existsSync} from 'node:fs';
import {generateKeyPairSync,X509Certificate,createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:net';
import {sign} from 'node:crypto';
import {digest} from './lib/authority-service.mjs';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {installedBroker} from './lib/disposition-broker.mjs';

assert.ok(existsSync('/.dockerenv')&&process.cwd()==='/tmp/lab'&&process.getuid()===0);
assert.equal(process.versions.node.split('.')[0],'24');
const pin=name=>createHash('sha256').update(new X509Certificate(readFileSync(name+'.crt')).raw).digest('hex');
const transport=generateKeyPairSync('ed25519');
const key=(pair=generateKeyPairSync('ed25519'))=>pair.publicKey.export({type:'spki',format:'der'}).toString('base64');
const full=process.env.RC76_PROVIDER==='1'?await import('./rc76-installed.mjs'):null;
const inventory='a'.repeat(64),journalDigest='b'.repeat(64);
const pair=[['1'.repeat(64),'2'.repeat(64)],['3'.repeat(64),'4'.repeat(64)]];
const coordinator=generateKeyPairSync('ed25519');
const policy={inventory,journalDigest,pair,observer:key(),reviewer:key(),disposition:key(),broker:key(transport),coordinator:key(coordinator)};
if(full)Object.assign(policy,full.pins);
const dir='/run/credentials-fixture',config='/etc/insight-studio';
mkdirSync(dir,{mode:0o700});
mkdirSync('/run/insight-studio');
chmodSync('/var/lib/insight-authority',0o700);
chownSync('/var/lib/insight-authority',2001,2001);
chownSync(dir,2001,2001);
chmodSync(config,0o755);
for(const [file,data] of Object.entries({
 policy:JSON.stringify(policy),broker:transport.privateKey.export({format:'pem',type:'pkcs8'}),
 listen:JSON.stringify({address:'127.0.0.1',port:8543,clientSha256:pin('controller.test')}),
 ca:readFileSync('controller.test.crt'),cert:readFileSync('localhost.crt'),key:readFileSync('localhost.key')
})){
 writeFileSync(dir+'/'+file,data,{mode:0o400});
 chownSync(dir+'/'+file,2001,2001);
}
const {assemble}=await import('./scripts/rc88-enrollment.mjs');
const {publishFirstPolicy}=await import('./scripts/rc88-install-policy.mjs');
const {inventory:inv,journalDigest:journal,pair:ordered,...roles}=policy;
const binding={inventory:inv,journalDigest:journal,pair:ordered};
const request={schema:1,purpose:'controller-enrollment',csrSha256:'c'.repeat(64),binding};
const records={csrSha256:request.csrSha256,binding:structuredClone(binding),roles};
const bytes=assemble({request,records},digest(request),digest(records));
assert.equal(bytes.toString(),JSON.stringify(policy));
assert.throws(()=>publishFirstPolicy(bytes,'f'.repeat(64)));
assert.ok(!existsSync(config+'/disposition.json'));
publishFirstPolicy(bytes,digest(policy));
assert.throws(()=>publishFirstPolicy(bytes,digest(policy)));
assert.deepEqual(readFileSync(config+'/disposition.json'),bytes);
for(const [file,data] of Object.entries({
 'proxy-ca.pem':readFileSync('localhost.crt'),'proxy-key.pem':readFileSync('controller.test.key'),
 'proxy-cert.pem':readFileSync('controller.test.crt'),
 'proxy.json':JSON.stringify({host:'localhost',port:8543,serverSha256:pin('localhost'),controllerGroup:2003,proxyUser:2002,proxyGroup:2002})
}))writeFileSync(config+'/'+file,data,{mode:0o600});
const endpoint='/run/insight-approvals/provider.sock';
mkdirSync('/run/insight-approvals');
const provider=full?await full.start(policy,coordinator):createServer(socket=>{
 let text='';
 socket.on('data',chunk=>{
  text+=chunk;
  if(!text.endsWith('\n'))return;
  const [scope,action,nonce,hash,data]=JSON.parse(text);
  assert.equal(scope,'rc75/provider');
  assert.equal(action,'preflight');
  assert.equal(hash,digest(policy));
  assert.deepEqual(data,{inventory,journalDigest,pair});
  const at=Date.now(),body='BOUND';
  const message=['rc75/lease',action,nonce,hash,digest(data),body,at];
  const signature=sign(null,Buffer.from(JSON.stringify(message)),coordinator.privateKey).toString('hex');
  socket.end(JSON.stringify({body,nonce,at,signature}));
 });
});
if(!full){
provider.listen(endpoint);
await once(provider,'listening');
chownSync(endpoint,0,2001);
chmodSync(endpoint,0o660);
}
const authority=spawn(process.execPath,['scripts/authority-service.mjs'],{uid:2001,gid:2001,env:{CREDENTIALS_DIRECTORY:dir},stdio:'inherit'});
const relay=spawn(process.execPath,['scripts/authority-proxy.mjs'],{stdio:'inherit'});
try{
 for(let i=0;i<100&&!existsSync('/run/insight-studio/disposition.sock');i++)await delay(30);
 const caller=async uid=>{
  const child=spawn(process.execPath,['--input-type=module','-e',[
  "import {installedBroker} from './lib/disposition-broker.mjs'",
  'const {policy:{inventory,journalDigest,pair},exchange}=installedBroker()',
  "console.log(exchange('preflight',{inventory,journalDigest,pair}))"
 ].join(';')],{uid,gid:uid,env:{},encoding:'utf8',timeout:6000});
  let stdout='',stderr='';
  child.stdout.on('data',chunk=>stdout+=chunk);
  child.stderr.on('data',chunk=>stderr+=chunk);
  const [status]=await once(child,'close');
  return {stdout,stderr,status};
 };
 const permitted=await caller(2003);
 assert.equal(permitted.status,0,permitted.stderr);
 assert.equal(permitted.stdout.trim(),'BOUND');
 assert.equal((await caller(2004)).status,1);
 if(full)await full.exercise();
 provider.close();
 if(!full)await once(provider,'close');
 assert.equal((await caller(2003)).status,1);
 assert.throws(()=>installedBroker().exchange('preflight',{inventory,journalDigest,pair:pair.toReversed()}));
 assert.equal(existsSync('/var/lib/insight-authority/retirement.json'),!!full);
 console.log('Isolated service preflight passed. Unauthorized user and mismatched pair denied.');
}finally{if(provider.listening)provider.close();relay.kill();authority.kill()}
