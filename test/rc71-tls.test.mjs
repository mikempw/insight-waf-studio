import test,{before,after} from 'node:test';
import assert from 'node:assert/strict';
import {createServer,connect} from 'node:tls';
import {createServer as plainServer,connect as plainConnect} from 'node:net';
import {once} from 'node:events';
import {createHash,generateKeyPairSync,sign,X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {measureSessions} from '../lib/ha-session-probe.mjs';
import {assessSessions} from '../lib/ha-session.mjs';

const id=n=>n.toString(16).repeat(64);
const plan={strategy:'ha',requestId:'tls-test',author:'tester',adapter:id(1),version:'17.5.1.6',
 build:'0.0.25',units:[{group:'lab',proposal:id(2),inverse:id(3),servicePlan:id(4),probeCount:32,
 members:['east','west'].map(target=>({target,baseline:id(5),expected:id(6),profile:id(7),postProfile:id(8)}))}]};
const dir=mkdtempSync(join(tmpdir(),'session-tls-'));
const servername='echo.example.test';
let cert,key,tls;
after(()=>rmSync(dir,{recursive:true,force:true}));
before(()=>{
 execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN='+servername,
  '-addext','subjectAltName=DNS:'+servername,'-keyout','key.pem','-out','cert.pem'],{cwd:dir,stdio:'ignore'});
 cert=readFileSync(join(dir,'cert.pem'));
 key=readFileSync(join(dir,'key.pem'));
 tls={servername,certificateSha256:createHash('sha256').update(new X509Certificate(cert).raw).digest('hex')};
});

async function lab(t,opts={},fault=0){
 const peers=[];
 let frames=0;
 const host='127.0.0.1';
 const server=createServer({cert,key},peer=>{
  peers.push(peer);
  peer.on('error',()=>{});
  let buffer='';
  peer.on('data',chunk=>{
   buffer+=chunk;
   while(buffer.includes('\n')){
    const line=buffer.slice(0,buffer.indexOf('\n')+1);
    buffer=buffer.slice(line.length);
    if(++frames===fault)peer.destroy();
    else peer.write(line);
   }
  });
 });
 server.listen(0,host);
 await once(server,'listening');
 const client=connect({host,port:server.address().port,servername,ca:cert,...opts});
 t.after(()=>{
  client.destroy();
  for(const p of peers)p.destroy();
  server.close();
 });
 await once(client,'secureConnect');
 return {client,peers,frames:()=>frames,options:{plan,runId:id(9),sockets:[client],tls,intervalMs:25}};
}

test('one authorized TLS connection across four phases binds the signed pin and DNS scope',async t=>{
 const {options,frames,peers}=await lab(t);
 let enrolled;
 const r=await measureSessions({...options,onEnroll:value=>{enrolled=value}});
 assert.equal(r.status,'COLLECTED',r.fault?.event);
 assert.equal(r.signed,false);
 assert.equal(frames(),80);
 assert.equal(peers.length,1);
 const pair=generateKeyPairSync('ed25519');
 const payload=JSON.stringify(r.data);
 const envelope={payload,signature:sign(null,Buffer.from(payload),pair.privateKey).toString('hex')};
 const context={plan,runId:options.runId,...enrolled,observerKey:pair.publicKey,now:r.data.at,tls};
 assert.equal(assessSessions(context,envelope).status,'CONSISTENT');
 for(const changed of [undefined,{...tls,servername:'other.test'},{...tls,certificateSha256:id(0)}])
  assert.equal(assessSessions({...context,tls:changed},envelope).status,'HOLD');
});

test('TLS requires explicit identity, matching leaf and approved DNS before writing',async t=>{
 const {options,client,frames}=await lab(t);
 for(const policy of [undefined,null,{},true,{...tls,certificateSha256:id(0)},
  {...tls,servername:'other.example.test'},{...tls,servername:'127.0.0.1'},
  {...tls,servername:'*.example.test'},{...tls,optional:true}]){
  await assert.rejects(measureSessions({...options,tls:policy}));
  assert.equal(client.bytesWritten,0);
 }
 assert.equal(frames(),0);
});

test('a matching pin cannot override an unauthorized peer',async t=>{
 const {options,client}=await lab(t,{ca:[],rejectUnauthorized:false});
 assert.equal(client.authorized,false);
 await assert.rejects(measureSessions(options));
 assert.equal(client.bytesWritten,0);
});

test('an authorized chain still needs an independently matched certificate SAN',async t=>{
 const alternate='alias.example.test';
 const {options,client}=await lab(t,{servername:alternate,checkServerIdentity:()=>undefined});
 assert.equal(client.authorized,true);
 await assert.rejects(measureSessions({...options,tls:{...tls,servername:alternate}}));
 assert.equal(client.bytesWritten,0);
});

test('peer disconnect at rejoin holds evidence without a TLS reconnect',async t=>{
 const {options,peers,client}=await lab(t,{},49);
 const r=await measureSessions(options);
 assert.equal(r.status,'HOLD');
 assert.equal(r.data,undefined);
 assert.deepEqual(r.acknowledged,[48]);
 assert.equal(peers.length,1);
 assert.equal(client.destroyed,true);
});

test('TLS policy refuses a plaintext socket before enrollment',async t=>{
 const server=plainServer(s=>s.on('error',()=>{}));
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 const client=plainConnect(server.address().port,'127.0.0.1');
 t.after(()=>{client.destroy();server.close()});
 await once(client,'connect');
 await assert.rejects(measureSessions({plan,runId:id(9),sockets:[client],tls}));
 assert.equal(client.bytesWritten,0);
});
