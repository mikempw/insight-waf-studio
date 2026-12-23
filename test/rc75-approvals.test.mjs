import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture,reviewFixture,hash} from './rc75-approval-fixture.mjs';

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
 const {run,receipt,lease,binding,window,message,proof}=reviewFixture(t);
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
 for(const bad of [message+' ',message.replace('ltm.pool.modify','ltm.pool.create'),message.replace(binding.evidence,hash('fake'))]){
  await assert.rejects(run('review',{message:bad},()=>{calls++},now));
 }
 assert.equal(calls,0);
});
