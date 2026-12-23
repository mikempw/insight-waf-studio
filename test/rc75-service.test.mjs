import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,randomUUID,X509Certificate,verify,createPublicKey} from 'node:crypto';
import {fork,execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {connect} from 'node:net';
import {dirname} from 'node:path';
import {mkdirSync,readFileSync} from 'node:fs';
import {setup} from './rc64-disposition-fixture.mjs';
import {openArchive} from '../lib/authority-archive.mjs';
import {createDispatcher,authorityServer,digest} from '../lib/authority-service.mjs';
import {proxyServer} from '../scripts/authority-proxy.mjs';

const linux={skip:process.platform!=='linux'};
const encode=key=>key.export({format:'der',type:'spki'}).toString('base64');
function fixture(t){
 const {db,path,archive:{trust,request}}=setup(t);
 const dir=dirname(path);
 mkdirSync(dir+'/archive',{mode:0o700});
 const transport=generateKeyPairSync('ed25519'),coordinator=generateKeyPairSync('ed25519');
 const policy={inventory:'c'.repeat(64),journalDigest:trust.journalDigest,pair:trust.pair,
  observer:encode(trust.observer),reviewer:encode(trust.reviewer),disposition:encode(trust.disposition),
  broker:encode(transport.publicKey),coordinator:encode(coordinator.publicKey)};
 t.mock.method(Date,'now',()=>751);
 const archive=openArchive(dir+'/archive',policy);
 let checks=0;
 const provider=async(action,data,nonce)=>{
  if(action==='attest')return {attestation:request.attestation,decidedAt:request.decidedAt};
  if(action==='decide')return request.signature;
  assert.ok(['preflight','check'].includes(action));
  if(action==='check')checks++;
  const body=action==='preflight'?'BOUND':{epoch:data.epoch,exclusive:true,ownersFenced:true,independentCustody:true};
  const message=['rc75/lease',action,nonce,digest(policy),digest(data),body,751];
  return {body,at:751,nonce,signature:sign(null,Buffer.from(JSON.stringify(message)),coordinator.privateKey).toString('hex')};
 };
 const options={policy,key:transport.privateKey,archive,provider};
 return {db,dir,path,policy,request,options,checks:()=>checks,dispatch:createDispatcher(options)};
}
function identity(dir,name){
 const key=dir+'/'+name+'.key',cert=dir+'/'+name+'.crt';
 execFileSync('openssl',['req','-x509','-nodes','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
  '-days','1','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,'-keyout',key,'-out',cert],{stdio:'ignore'});
 const raw=readFileSync(cert);
 return {tls:{key:readFileSync(key),cert:raw},pin:createHash('sha256').update(new X509Certificate(raw).raw).digest('hex')};
}
async function listen(t,dir,dispatch){
 const server=identity(dir,'localhost'),client=identity(dir,'controller.test');
 const events=[];
 const remote=authorityServer({...server.tls,ca:client.tls.cert,clientSha256:client.pin},dispatch,
  (event,id,action)=>events.push([event,action]));
 remote.listen(0,'127.0.0.1');
 t.after(()=>remote.close());
 await once(remote,'listening');
 const local=proxyServer({...client.tls,ca:server.tls.cert,host:'localhost',port:remote.address().port,serverSha256:server.pin});
 const socket=dir+'/proxy';
 local.listen(socket);
 t.after(()=>local.close());
 await once(local,'listening');
 return {socket,events};
}
test('controller, proxy, TLS broker, external approvals and archive preserve both quarantines',linux,async t=>{
 const {db,dir,path,policy,request,checks,dispatch}=fixture(t);
 const {socket,events}=await listen(t,dir,dispatch);
 const controller=fork(new URL('rc75-controller-fixture.mjs',import.meta.url),[],{env:{},execArgv:[]});
 t.after(()=>controller.kill());
 const done=once(controller,'message',{signal:AbortSignal.timeout(12000)});
 controller.send({policy,path,socket,observation:request.observation});
 const [{preflight,result,receipt}]=await done;
 assert.equal(preflight,'BOUND');
 assert.deepEqual(result,{status:'RETIRED_UNVERIFIED',historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 assert.deepEqual(receipt,{policy,request,recordedAt:750});
 assert.equal(checks(),6);
 assert.equal(db.prepare("SELECT count(*) AS n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
 assert.deepEqual(events.map(x=>x[1]),['preflight','attest','check','decide','check','archive','retrieve','check','retrieve']);
});
test('reject wrong key, scope, nonce replay, premature archive and unapproved decisions',linux,async t=>{
 const {dispatch,policy,request,options}=fixture(t);
 const {inventory,journalDigest,pair}=policy;
 const raw=(action,data)=>Buffer.from(JSON.stringify(['rc65/disposition',action,randomUUID(),digest(policy),data]));
 const valid=raw('preflight',{inventory,journalDigest,pair});
 assert.throws(()=>createDispatcher({...options,key:generateKeyPairSync('ed25519').privateKey}));
 await assert.rejects(createDispatcher({...options,provider:async()=>({body:'BOUND'})})(valid));
 await dispatch(valid);
 await assert.rejects(dispatch(valid));
 await assert.rejects(dispatch(raw('preflight',{inventory,journalDigest,pair:pair.toReversed()})));
 await assert.rejects(dispatch(raw('attest',{observation:request.observation,inventory,extra:true})));
 await assert.rejects(dispatch(raw('archive',{request,policy,recordedAt:750})));
 await dispatch(raw('attest',{observation:request.observation,inventory}));
 await assert.rejects(dispatch(raw('decide',{request,payload:'unapproved'})));
 assert.equal(options.archive.exists(),false);
});

async function signedReadiness(socket,message,key,expected){
 const client=connect(socket);
 client.setTimeout(3000,()=>client.destroy(Error('Prepare timeout')));
 client.write(Buffer.concat([message,Buffer.from('\n')]));
 const parts=[];
 for await(const part of client)parts.push(part);
 const {body,signature}=JSON.parse(Buffer.concat(parts));
 assert.equal(body,expected);
 const signed=Buffer.from(JSON.stringify(['rc65/reply',digest(JSON.parse(message)),body]));
 assert.ok(verify(null,signed,createPublicKey(key),Buffer.from(signature,'hex')));
}

test('prepare relays only signed readiness and does not authorize a disposition',linux,async t=>{
 const {db,dir,policy,request,options}=fixture(t);
 const sample={observation:request.observation,inventory:policy.inventory};
 const states=['WAITING','READY'];
 let calls=0;
 const dispatch=createDispatcher({...options,provider:async(action,data,nonce)=>{
  assert.equal(action,'prepare');
  assert.deepEqual(data,sample);
  assert.equal(nonce,null);
  return states[calls++];
 }});
 const {socket,events}=await listen(t,dir,dispatch);
 const raw=action=>Buffer.from(JSON.stringify(['rc65/disposition',action,randomUUID(),digest(policy),sample]));
 for(const expected of states){
  const message=raw('prepare');
  await signedReadiness(socket,message,options.key,expected);
  await assert.rejects(dispatch(message));
 }
 assert.deepEqual(events.map(x=>x[1]),['prepare','prepare']);
 for(const action of ['check','decide','archive'])await assert.rejects(dispatch(raw(action)));
 assert.equal(calls,2);
 assert.equal(options.archive.exists(),false);
 assert.equal(db.prepare("SELECT count(*) AS n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
 assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='incident_retirements'").get().n,0);
});

test('prepare checks scope, freshness, response type and absence of an active decision',linux,async t=>{
 const {options,request,policy}=fixture(t);
 const sample={inventory:policy.inventory,observation:request.observation};
 const raw=(data=sample,hash=digest(policy),action='prepare')=>
  Buffer.from(JSON.stringify(['rc65/disposition',action,randomUUID(),hash,data]));
 let calls=0;
 const dispatch=createDispatcher({...options,provider:async(...args)=>{
  if(args[0]==='prepare'){calls++;return 'READY'}
  return options.provider(...args);
 }});
 for(const bad of [null,{},request,{...sample,admin:true},{...sample,inventory:'a'.repeat(64)},
   ...[{finished:752},{quarantines:1},{purpose:'review'},{configuredObjects:1},{challenge:'bad'},
    {evidence:'bad'},{historicalRecoveryVerified:true},{decision:'accepted'},
    {decision:{status:'HOLD',reason:'INDEPENDENT_FENCE_AND_REVIEW_REQUIRED',historicalRecoveryVerified:false,
      reentryAuthorized:false,deploymentEnabled:false}}].map(change=>
     ({...sample,observation:{...sample.observation,...change}}))]){
  await assert.rejects(dispatch(raw(bad)));
 }
 await assert.rejects(dispatch(raw(sample,'0'.repeat(64))));
 await dispatch(raw(sample,digest(policy),'attest'));
 await assert.rejects(dispatch(raw()));
 assert.equal(calls,0);
 for(const reply of [null,true,'BOUND','ready','READY ',{body:'READY'},['WAITING'],request.attestation]){
  const bad=createDispatcher({...options,provider:async()=>reply});
  await assert.rejects(bad(raw()));
 }
 for(const scenario of ['stale','expired-during-handoff','archive','archive-during-handoff']){
  let exists=scenario==='archive';
  let time=sample.observation.started+60000-Number(scenario!=='stale');
  const changing=createDispatcher({...options,clock:()=>time,archive:{exists:()=>exists},provider:async()=>{
   calls++;
   if(scenario==='expired-during-handoff')time++;
   if(scenario==='archive-during-handoff')exists=true;
   return 'READY';
  }});
  await assert.rejects(changing(raw()));
 }
 assert.equal(calls,2);
});

function reviewSample(policy){
 const {inventory,journalDigest}=policy;
 const samples=[digest('first'),digest('second')],started=1400,finished=1500;
 const challenge=randomUUID();
 const evidence=digest([challenge,inventory,journalDigest,samples,started,finished]);
 const binding={controller:digest('process'),adapter:digest('build'),inventory,journalDigest,
  previousEvidence:digest('prior'),challenge,evidence};
 return {binding,samples,started,finished};
}

test('prepareReview supplies the pinned receipt only to the provider and grants no authority',linux,async t=>{
 const {db,dir,policy,request,options}=fixture(t);
 const receipt={policy,request,recordedAt:750};
 const data=reviewSample(policy);
 const raw=(action='prepareReview',payload=data)=>
  Buffer.from(JSON.stringify(['rc65/disposition',action,randomUUID(),digest(policy),payload]));
 const states=['WAITING','READY'];
 let calls=0;
 const dispatch=createDispatcher({...options,clock:()=>1550,provider:async(action,body,nonce)=>{
  assert.equal(action,'prepareReview');
  assert.deepEqual(body,{...data,receipt});
  assert.equal(nonce,null);
  return states[calls++];
 }});
 await assert.rejects(dispatch(raw()));
 assert.equal(calls,0);
 options.archive.store(receipt);
 const {socket,events}=await listen(t,dir,dispatch);
 for(const expected of states){
  const message=raw();
  await signedReadiness(socket,message,options.key,expected);
  await assert.rejects(dispatch(message));
 }
 assert.equal(calls,2);
 assert.deepEqual(events.map(event=>event[1]),['prepareReview','prepareReview']);
 for(const action of ['check','decide','archive','review','attest'])await assert.rejects(dispatch(raw(action)));
 assert.equal(calls,2);
 assert.deepEqual(options.archive.retrieve(),receipt);
 assert.equal(db.prepare("SELECT count(*) AS n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
});

test('prepareReview rejects substituted samples, changed receipts and stale replies',linux,async t=>{
 const {options,request,policy}=fixture(t);
 const receipt={policy,request,recordedAt:750};
 options.archive.store(receipt);
 const data=reviewSample(policy);
 const raw=(payload=data)=>
  Buffer.from(JSON.stringify(['rc65/disposition','prepareReview',randomUUID(),digest(policy),payload]));
 let calls=0;
 const dispatch=createDispatcher({...options,clock:()=>1550,provider:async()=>{calls++;return 'READY'}});
 const duplicate=structuredClone(data);
 duplicate.samples[1]=duplicate.samples[0];
 duplicate.binding.evidence=digest([duplicate.binding.challenge,policy.inventory,policy.journalDigest,
  duplicate.samples,duplicate.started,duplicate.finished]);
 for(const bad of [null,{},duplicate,{...data,receipt},{...data,samples:data.samples.toReversed()},
   {...data,finished:1600},{...data,started:1401},{...data,samples:['invalid',data.samples[1]]},
   ...[{inventory:digest('wrong')},{journalDigest:digest('wrong')},{admin:true},{evidence:digest('wrong')}]
    .map(patch=>({...data,binding:{...data.binding,...patch}}))]){
  await assert.rejects(dispatch(raw(bad)));
 }
 assert.equal(calls,0);
 for(const invalid of [true,'APPROVED',{body:'READY'},['WAITING'],request.attestation]){
  const malformed=createDispatcher({...options,clock:()=>1550,provider:async()=>invalid});
  await assert.rejects(malformed(raw()));
 }
 for(const scenario of ['receipt','expiry']){
  let time=scenario==='expiry'?data.started+59999:1550;
  const current=structuredClone(receipt);
  const racing=createDispatcher({...options,clock:()=>time,archive:{retrieve:()=>current},provider:async()=>{
   calls++;
   if(scenario==='expiry')time++;
   else current.recordedAt--;
   return 'READY';
  }});
  await assert.rejects(racing(raw()));
 }
 assert.equal(calls,2);
});
