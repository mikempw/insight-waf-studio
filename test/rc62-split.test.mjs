import test from 'node:test';
import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {createPublicKey} from 'node:crypto';
import {openJournal} from '../lib/execution-journal.mjs';

const plan={requestId:'split',target:'ve',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter'].map((k,i)=>[k,String(i+1).repeat(64)]))};

async function party(t,role){
 const worker=fork(new URL('./rc62-party.mjs',import.meta.url),[role],{execArgv:[],env:{}});
 t.after(()=>worker.kill());
 const receive=async()=>(await once(worker,'message',{signal:AbortSignal.timeout(5000)}))[0];
 const {pin}=await receive();
 const publicKey=createPublicKey({type:'spki',format:'der',key:Buffer.from(pin,'base64')});
 return {pin,publicKey,send:async request=>{
  const reply=receive();worker.send(request);return reply;
 }};
}
for(const disagree of [false,true])test('separate recovery parties with '+(disagree?'conflicting':'consistent')+' retained observations',async t=>{
 const [observer,reviewer,coordinator]=await Promise.all(['observer','reviewer','coordinator'].map(role=>party(t,role)));
 let now=100,trust;
 const j=openJournal(':memory:',{clock:()=>now,readFence:()=>({...trust,publicKey:coordinator.publicKey}),
  recoveryKeys:{observer:observer.publicKey,reviewer:reviewer.publicKey}});
 t.after(()=>j.close());
 const scope=j.approve(plan,'peer',110);
 j.begin(plan);j.record(scope,'APPLYING');now=120;j.record(scope,'QUARANTINED');
 const {challenge,held}=j.recoveryChallenge(scope);
 const identity={scope,challenge,target:plan.target,adapter:plan.adapter};
 const fence=await coordinator.send({op:'grant',scope:identity});
 trust={...identity,pin:coordinator.pin,activeEpoch:fence.epoch};
 const row={...identity,held,state:'QUARANTINED',author:plan.author,observer:observer.pin,reviewerKey:reviewer.pin,reviewer:'peer'};
 const view={running:plan.baseline,profile:plan.profile,version:plan.version,
  build:plan.build,ha:plan.ha,active:true,ready:true,settled:true};
 const sample={...identity,kind:'rc56-recovery',started:125,finished:140,fence,
  ownerFenced:true,exclusive:true,first:{...view,at:125},last:{...view,at:140},
  service:{servicePlan:plan.servicePlan,at:130,status:'PASS',required:16,passed:16,failedAttempts:0}};
 const other=structuredClone(sample);
 if(disagree)other.service.failedAttempts=1;
 for(const [worker,local] of [[observer,sample],[reviewer,other]]){
  assert.deepEqual(await worker.send({op:'setup',plan,row,trust,sample:local}),{ready:true});
 }
 assert.deepEqual(await reviewer.send({op:'observe'}),{refused:true});
 const receipt=await observer.send({op:'observe'});
 assert.equal(receipt.payload,JSON.stringify(sample));
 assert.deepEqual(await observer.send({op:'review',receipt}),{refused:true});
 assert.deepEqual(await reviewer.send({op:'review',receipt:{...receipt,observerSignature:'0'.repeat(128)}}),{refused:true});
 const proof=await reviewer.send({op:'review',receipt});
 now=155;
 if(disagree){
  assert.deepEqual(proof,{refused:true});
  assert.throws(()=>j.reconcile(plan,proof));
  assert.equal(j.pending()[0].state,'QUARANTINED');
 }else{
  assert.equal(j.reconcile(plan,proof).status,'RECOVERED_FAILURE');
  assert.throws(()=>j.reconcile(plan,proof));
 }
});
