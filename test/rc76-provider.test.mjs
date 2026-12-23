import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fixture,reviewFixture,hash} from './rc75-approval-fixture.mjs';
import {openProvider,enrollProvider} from '../lib/approval-provider.mjs';

const raw=v=>Buffer.from(JSON.stringify(v));
function make(t,review=false){
 const f=review?reviewFixture(t):fixture(t);
 const {receipt,coordinator,window,binding,message,proof}=f;
 const {policy,request}=receipt;
 const {inventory,journalDigest,pair}=policy;
 const bindings={inventory,journalDigest,pair};
 const dir=mkdtempSync(join(tmpdir(),'provider-'));
 const record=review?{kind:'review',receipt,binding,window,message,proof}:{kind:'retirement',request};
 const {epoch,since,expires}=window??request.attestation;
 const fence={policy:hash(policy),epoch,since,expires,exclusive:true,ownersFenced:true,independentCustody:true};
 const state={time:review?1550:750,identity:'owner',fence,record};
 const settings={policyBytes:raw(policy),bindings,key:coordinator.privateKey,path:join(dir,'actions.sqlite'),
  readFence:()=>({bytes:raw(state.fence),identity:state.identity}),
  publish:body=>{state.request=JSON.parse(body)},readDecision:()=>state.record&&raw(state.record),clock:()=>state.time};
 assert.throws(()=>openProvider(settings));
 enrollProvider(settings);
 assert.throws(()=>enrollProvider(settings));
 let provider=openProvider(settings);
 t.after(()=>{provider.close();rmSync(dir,{recursive:true,force:true})});
 const wire=(a,d,n)=>raw(['rc75/provider',a,n,hash(policy),d]);
 const ask=(...args)=>JSON.parse(provider.answer(wire(...args)));
 const restart=()=>{provider.close();provider=openProvider(settings)};
 return {...f,settings,state,bindings,ask,restart};
}
test('provider and broker verify all retirement actions and retain issued IDs across restart',async t=>{
 const {run,ask,bindings,attest,sample,check,decide,signature,restart}=make(t);
 assert.equal(await run('preflight',bindings,ask),'BOUND');
 assert.equal(ask('prepare',sample,null),'READY');
 assert.deepEqual(await run('attest',sample,ask),attest);
 assert.equal((await run('check',check,ask)).ownersFenced,true);
 assert.equal(await run('decide',decide,ask),signature);
 const id=randomUUID();
 ask('check',check,id);
 restart();
 assert.throws(()=>ask('check',check,id));
 assert.throws(()=>ask('attest',sample,null));
 assert.throws(()=>ask('decide',decide,null));
 assert.equal((await run('check',check,ask)).exclusive,true);
});
test('a lease check cannot substitute for readiness',t=>{
 const {ask,sample,check}=make(t);
 ask('check',check,randomUUID());
 assert.throws(()=>ask('attest',sample,null));
});
test('review verifies fresh windows before and after retained proof',async t=>{
 const {run,ask,message,proof,receipt,binding}=make(t,true);
 const parts=JSON.parse(message);
 assert.equal(ask('prepareReview',{binding,samples:parts[9],started:parts[13],finished:parts[14],receipt},null),'READY');
 assert.deepEqual(await run('review',{message},ask,()=>1550),proof);
 await assert.rejects(run('review',{message},ask,()=>1550));
});
test('wrong policy, missing scope, malformed nonce, key substitution and rollback of clock fail closed',t=>{
 const {ask,check,bindings,settings,state}=make(t);
 assert.throws(()=>openProvider({...settings,key:generateKeyPairSync('ed25519').privateKey}));
 assert.throws(()=>openProvider({...settings,bindings:{...bindings,inventory:'0'.repeat(64)}}));
 assert.throws(()=>ask('preflight',{...bindings,pair:bindings.pair.toReversed()},randomUUID()));
 assert.throws(()=>ask('sign',check,null));
 assert.throws(()=>ask('check',check,'other'));
 assert.throws(()=>ask('check',{...check,admin:true},randomUUID()));
 ask('check',check,randomUUID());
 state.time--;
 assert.throws(()=>ask('check',check,randomUUID()));
});
for(const change of ['expired','revoked','owner','record','unlocked']){
 test('refuse '+change+' and prevent reopening observed window after restart',t=>{
  const {ask,check,state,restart,settings}=make(t);
  const probe=()=>ask('check',check,randomUUID());
  probe();
  const original=structuredClone(state);
  if(change==='expired')state.time=state.fence.expires;
  if(change==='revoked')state.fence.ownersFenced=false;
  if(change==='owner')state.identity='replacement';
  if(change==='record')state.record.request.signature='0'.repeat(128);
  if(change==='unlocked')state.identity='';
  assert.throws(probe);
  Object.assign(state,original);
  restart();
  assert.throws(probe);
 });
}
test('fence lost during commit denies the reply and later probes',t=>{
 const {ask,check,settings,restart}=make(t);
 const probe=()=>ask('check',check,randomUUID());
 probe();
 let calls=0;
 const original=settings.readFence;
 settings.readFence=()=>{if(++calls===3)throw Error();return original()};
 restart();
 assert.throws(probe);
 assert.equal(calls,3);
 assert.throws(probe);
});

test('handoff binds one request to the same owner through restart and consumes readiness once',t=>{
 const {state,sample,ask,restart,bindings,attest}=make(t);
 const record=state.record;
 assert.throws(()=>ask('attest',sample,null));
 state.record=undefined;
 assert.equal(ask('prepare',sample,null),'WAITING');
 assert.deepEqual(state.request,{schema:1,policy:state.fence.policy,...bindings,epoch:state.fence.epoch,
  since:state.fence.since,expires:state.fence.expires,observation:sample.observation});
 restart();
 assert.equal(ask('prepare',sample,null),'WAITING');
 state.record=record;
 assert.equal(ask('prepare',sample,null),'READY');
 restart();
 assert.deepEqual(ask('attest',sample,null),attest);
 assert.throws(()=>ask('prepare',sample,null));
 assert.throws(()=>ask('attest',sample,null));
});
for(const cause of ['owner','signature','challenge','publish','expired','revoked']){
 test('handoff refuses '+cause+' and persists the observed loss',t=>{
  const {state,sample,ask,restart,settings}=make(t);
  const saved=structuredClone(state);
  state.record=undefined;
  const poll=()=>ask('prepare',sample,null);
  assert.equal(poll(),'WAITING');
  const publish=settings.publish;
  if(cause==='owner')state.identity='other';
  if(cause==='signature'){
   state.record=structuredClone(saved.record);
   state.record.request.signature='0'.repeat(128);
  }
  if(cause==='challenge')sample.observation.challenge=randomUUID();
  if(cause==='publish')settings.publish=()=>{state.identity='lost'};
  if(cause==='expired')state.time=state.fence.expires;
  if(cause==='revoked')state.fence.exclusive=false;
  assert.throws(poll);
  Object.assign(state,saved);
  sample.observation=saved.record.request.observation;
  settings.publish=publish;
  restart();
  assert.throws(poll);
  assert.throws(()=>ask('attest',sample,null));
 });
}
