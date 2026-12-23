import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,randomUUID,X509Certificate} from 'node:crypto';
import {fork,execFileSync} from 'node:child_process';
import {once} from 'node:events';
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
test('controller, proxy, TLS broker, external approvals and archive preserve both quarantines',linux,async t=>{
 const {db,dir,path,policy,request,checks,dispatch}=fixture(t);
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
 assert.deepEqual(events.map(x=>x[1]),['preflight','attest','check','decide','check','archive','check','retrieve']);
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
