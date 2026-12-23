import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,randomUUID} from 'node:crypto';
import {setup} from './rc64-disposition-fixture.mjs';
import {reviewMessage} from '../lib/requalification.mjs';
import {approved,authorityPayload} from '../lib/authority-approvals.mjs';

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin=k=>k.export({type:'spki',format:'der'}).toString('base64');
const signed=(k,text)=>sign(null,Buffer.from(text),k.privateKey).toString('hex');

function fixture(t){
 const {archive,syntheticSigners}=setup(t);
 const {trust,request,recordedAt}=archive;
 const coordinator=generateKeyPairSync('ed25519');
 const {observer,reviewer}=syntheticSigners;
 const policy={inventory:hash('inventory'),journalDigest:trust.journalDigest,pair:trust.pair,
  observer:pin(trust.observer),reviewer:pin(trust.reviewer),disposition:pin(trust.disposition),
  broker:pin(generateKeyPairSync('ed25519').publicKey),coordinator:pin(coordinator.publicKey)};
 const receipt={policy,request,recordedAt};
 const {signature,...unsigned}=request;
 const {observation,...attest}=unsigned;
 const decide={request:unsigned,payload:authorityPayload(unsigned,policy,750)};
 const check={epoch:trust.activeEpoch,challenge:trust.challenge,evidence:trust.evidence};
 const lease=(action,data,nonce,body,at)=>({body,at,nonce,
  signature:signed(coordinator,JSON.stringify(['rc75/lease',action,nonce,hash(policy),hash(data),body,at]))});
 const run=(action,data,provider,clock=()=>750,stored=receipt)=>approved(action,data,policy,provider,clock,stored);
 return {receipt,run,signature,decide,check,lease,attest,archive,observer,reviewer,coordinator,
  sample:{observation,inventory:policy.inventory}};
}

test('attestation and disposition signatures bind exact approved bytes and current time',async t=>{
 const {run,attest,sample,decide,signature}=fixture(t);
 assert.deepEqual(await run('attest',sample,()=>attest),attest);
 assert.equal(await run('decide',decide,()=>signature),signature);
 await assert.rejects(run('attest',sample,()=>({...attest,decidedAt:800})));
 await assert.rejects(run('decide',decide,()=>attest.attestation.reviewSignature));
 for(const times of [[750,749],[750,1200]])await assert.rejects(run('decide',decide,()=>signature,()=>times.shift()));
 let calls=0;
 const provider=()=>{calls++};
 for(const [action,data] of [
  ['sign',decide],['attest',{...sample,inventory:hash('new')}],['attest',{...sample,admin:true}],
  ['decide',{...decide,payload:decide.payload+' '}],['decide',{...decide,request:{...decide.request,signature}}],
  ['attest',{...sample,observation:{...sample.observation,configuredObjects:1}}]
 ])await assert.rejects(run(action,data,provider));
 assert.equal(calls,0);
});

test('lease checks require fresh coordinator signature over the exact request and nonce',async t=>{
 const {run,lease,check}=fixture(t);
 const body={epoch:check.epoch,exclusive:true,ownersFenced:true,independentCustody:true};
 let captured;
 const ask=provider=>run('check',check,provider);
 assert.deepEqual(await ask((a,d,n)=>captured=lease(a,d,n,body,750)),body);
 await assert.rejects(ask(()=>body));
 await assert.rejects(ask(()=>captured));
 await assert.rejects(ask((a,d,n)=>lease(a,{...d,evidence:hash('other')},n,body,750)));
 await assert.rejects(ask((a,d,n)=>lease(a,d,n,body,751)));
 await assert.rejects(ask((a,d,n)=>lease(a,d,n,{...body,ownersFenced:false},750)));
 await assert.rejects(ask((a,d,n)=>({...lease(a,d,n,body,750),signature:'0'.repeat(128)})));
});

test('review and window require verified archive, matching scope and independent signatures',async t=>{
 const {run,receipt,archive,observer,reviewer,coordinator,lease}=fixture(t);
 const {inventory:anchor,journalDigest:incident}=receipt.policy;
 const observations=[hash('a'),hash('b')];
 const sample=(started,finished)=>{
  const challenge=randomUUID();
  const evidence=hash([challenge,anchor,incident,observations,started,finished]);
  return {...archive.request.observation,challenge,evidence,started,finished};
 };
 const previous=sample(300,400),observation=sample(1400,1500);
 const context={anchor,incident,previous,observation,observations};
 const binding={controller:hash('process'),adapter:hash('build'),inventory:anchor,journalDigest:incident,
  previousEvidence:previous.evidence,challenge:observation.challenge,evidence:observation.evidence};
 const window={epoch:hash('new'),since:1300,expires:1900,exclusive:true,formerOwnersFenced:true,independentCustody:true};
 const trust={...binding,...window,observer:observer.publicKey,reviewer:reviewer.publicKey,coordinator:coordinator.publicKey};
 const message=reviewMessage(context,archive,trust,1550);
 const grant=signed(coordinator,message);
 const body=JSON.stringify(['rc64/observe',hash(message),grant]);
 const witness=signed(observer,body);
 const reviewedAt=1540;
 const review=signed(reviewer,JSON.stringify(['rc64/review',hash(body),witness,reviewedAt,'REVIEW_ONLY']));
 const proof={grant,witness,reviewedAt,review};
 const now=()=>1550;
 assert.deepEqual(await run('window',binding,(a,d,n)=>lease(a,d,n,window,1550),now),window);
 const provider=(candidate,change={})=>{
  let count=0;
  return (a,d,n)=>{
   if(a==='review')return candidate;
   assert.equal(a,'window');
   assert.deepEqual(d,binding);
   return lease(a,d,n,++count===1?window:{...window,...change},1550);
  };
 };
 assert.deepEqual(await run('review',{message},provider(proof),now),proof);
 for(const change of [{epoch:hash('other')},{since:1301},{expires:1899},{exclusive:false}]){
  await assert.rejects(run('review',{message},provider(proof,change),now));
 }
 await assert.rejects(run('window',binding,(a,d,n)=>lease(a,d,n,{...window,expires:1550},1550),now));
 await assert.rejects(run('review',{message},()=>proof,now,{...receipt,recordedAt:751}));
 for(const key of ['grant','witness','review'])await assert.rejects(run('review',{message},provider({...proof,[key]:'0'.repeat(128)}),now));
 let calls=0;
 for(const bad of [message+' ',message.replace('ltm.pool.modify','ltm.pool.create'),message.replace(observation.evidence,hash('fake'))]){
  await assert.rejects(run('review',{message:bad},()=>{calls++},now));
 }
 assert.equal(calls,0);
});
