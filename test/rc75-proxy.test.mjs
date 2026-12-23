import test,{before,after} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:tls';
import {connect} from 'node:net';
import {once} from 'node:events';
import {createHash,randomUUID,X509Certificate} from 'node:crypto';
import {chmodSync,mkdtempSync,readFileSync,rmSync,writeFileSync,lstatSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {execFileSync,spawn} from 'node:child_process';
import {proxyServer} from '../scripts/authority-proxy.mjs';

const dir=mkdtempSync(tmpdir()+'/rc75proxy-'),socket=dir+'/local';
const valid=JSON.stringify(['rc65/disposition','preflight',randomUUID(),'a'.repeat(64),{}])+'\n';
const answer=JSON.stringify({body:'BOUND',signature:'b'.repeat(128)});
let material,settings,wrongName;
before(()=>{
 function pair(name){
  const key=dir+'/'+name+'.key',cert=dir+'/'+name+'.crt';
  execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN='+name,
   '-addext','subjectAltName=DNS:'+name,'-keyout',key,'-out',cert],{stdio:'ignore'});
  return {key:readFileSync(key),cert:readFileSync(cert)};
 }
 const server=pair('localhost'),client=pair('controller.test');
 wrongName=pair('wrong.test');
 material={...server,ca:client.cert,requestCert:true,rejectUnauthorized:true};
 settings={...client,ca:server.cert,host:'localhost',port:443,
  serverSha256:createHash('sha256').update(new X509Certificate(server.cert).raw).digest('hex')};
});
after(()=>rmSync(dir,{recursive:true,force:true}));
async function run(t,changes={},response=answer,identity={}){
 const seen=[];
 const remote=createServer({...material,...identity},link=>{
  assert.ok(link.authorized);
  assert.equal(link.getProtocol(),'TLSv1.3');
  link.on('error',()=>{});
  let data='';
  link.on('data',part=>{
   data+=part;
   if(data.endsWith('\n')){
    seen.push(data);
    link.end(response);
   }
  });
 });
 remote.listen(0,'localhost');
 await once(remote,'listening');
 t.after(()=>remote.close());
 const relay=proxyServer({...settings,port:remote.address().port,...changes});
 relay.listen(socket);
 await once(relay,'listening');
 t.after(()=>relay.close());
 return seen;
}
async function ask(input){
 const local=connect(socket);
 let result='';
 local.on('data',chunk=>result+=chunk);
 await once(local,'connect');
 local.write(input);
 await once(local,'close');
 return result;
}
test('relay preserves one line over mutual TLS and closes without response delimiter',async t=>{
 const seen=await run(t);
 assert.equal(await ask(valid),answer);
 assert.deepEqual(seen,[valid]);
});
test('malformed, unknown action, oversized and multiple requests never reach the authority',async t=>{
 const seen=await run(t);
 for(const input of ['{}\n',valid.replace('preflight','execute'),valid+valid,' '.repeat(32769)+'\n',valid.replace('[','[ ')]){
  assert.equal(await ask(input),'');
 }
 assert.deepEqual(seen,[]);
});
for(const [name,changes] of Object.entries({pin:()=>({serverSha256:'0'.repeat(64)}),
 ca:()=>({ca:settings.cert}),client:()=>({key:material.key,cert:material.cert})})){
 test('reject untrusted '+name,async t=>{
  const seen=await run(t,changes());
  assert.equal(await ask(valid),'');
  assert.deepEqual(seen,[]);
 });
}
test('trusted pinned certificate with incorrect DNS SAN cannot receive a request',async t=>{
 const pin=createHash('sha256').update(new X509Certificate(wrongName.cert).raw).digest('hex');
 const seen=await run(t,{serverSha256:pin,ca:wrongName.cert},answer,wrongName);
 assert.equal(await ask(valid),'');
 assert.deepEqual(seen,[]);
});
for(const [name,body] of [['extra bytes',answer+'\n'],['oversized','x'.repeat(32769)],['invalid envelope','{}']]){
 test('discard '+name,async t=>{
  await run(t,{},body);
  assert.equal(await ask(valid),'');
 });
}
test('fixed socket ownership and irreversible drop in an isolated child',{skip:process.getuid?.()!==0},async t=>{
 const {host,port,serverSha256}=settings;
 const config={host,port,serverSha256,controllerGroup:65533,proxyGroup:65534,proxyUser:65534};
 for(const [file,data] of Object.entries({'proxy.json':JSON.stringify(config),'proxy-ca.pem':settings.ca,
  'proxy-cert.pem':settings.cert,'proxy-key.pem':settings.key}))writeFileSync(dir+'/'+file,data,{mode:0o600});
 const source='import {start} from '+JSON.stringify(new URL('../scripts/authority-proxy.mjs',import.meta.url).href)+
  ';const d=process.argv[1];await start(d,d);console.log(process.getuid(),process.getgid(),process.getgroups());';
 chmodSync(dir+'/proxy-key.pem',0o644);
 assert.throws(()=>execFileSync(process.execPath,['--input-type=module','-e',source,dir],{stdio:'ignore',timeout:2000}),
  e=>e.status===1);
 chmodSync(dir+'/proxy-key.pem',0o600);
 const child=spawn(process.execPath,['--input-type=module','-e',source,dir]);
 t.after(()=>child.kill());
 const [data]=await once(child.stdout,'data',{signal:AbortSignal.timeout(3000)});
 assert.match(data.toString(),/^65534 65534 \[ 65534 \]/);
 const status=lstatSync(dir+'/disposition.sock');
 assert.ok(status.isSocket());
 assert.deepEqual([status.uid,status.gid,status.mode&0o777],[0,65533,0o660]);
 assert.throws(()=>execFileSync(process.execPath,['--input-type=module','-e',source,dir],{stdio:'ignore',timeout:2000}),
  e=>e.status===1);
});
