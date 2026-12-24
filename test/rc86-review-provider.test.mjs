// Synthetic approvals and disposable storage. These tests never use an
// installed policy, a controller journal, or a management channel.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {reviewFixture,hash} from './rc75-approval-fixture.mjs';
import {openProvider,enrollProvider} from '../lib/approval-provider.mjs';

const raw=value=>Buffer.from(JSON.stringify(value));
function setup(t){
 const {receipt,coordinator,binding,window,message,proof,run}=reviewFixture(t);
 const {policy}=receipt;
 const {inventory,journalDigest,pair}=policy;
 const {epoch,since,expires}=window;
 const parts=JSON.parse(message);
 const handoff=structuredClone({binding,samples:parts[9],started:parts[13],finished:parts[14],receipt});
 const record={kind:'review',receipt,binding,window,message,proof};
 const state={now:1550,owner:'broker-a',loseOwnerDuringPublish:false,published:[],record:undefined,
  fence:{policy:hash(policy),epoch,since,expires,exclusive:true,ownersFenced:true,independentCustody:true}};
 const dir=mkdtempSync(join(tmpdir(),'rc86-review-'));
 let provider;
 t.after(()=>{provider?.close();rmSync(dir,{recursive:true,force:true})});
 const settings={
  policyBytes:raw(policy),bindings:{inventory,journalDigest,pair},key:coordinator.privateKey,
  path:join(dir,'actions.sqlite'),clock:()=>state.now,
  readFence:()=>({bytes:raw(state.fence),identity:state.owner}),
  publish:bytes=>{
   state.published.push(JSON.parse(bytes));
   if(state.loseOwnerDuringPublish)state.owner='broker-b';
  },
  readDecision:()=>state.record&&raw(state.record)
 };
 enrollProvider(settings);
 const restart=()=>{provider?.close();provider=openProvider(settings)};
 restart();
 const ask=(action,data,nonce=null)=>JSON.parse(provider.answer(raw(['rc75/provider',action,nonce,hash(policy),data])));
 const prepare=()=>ask('prepareReview',handoff);
 return {state,record,handoff,ask,prepare,restart,run};
}

test('review handoff publishes the sampled pair, survives restart and yields one retained proof',async t=>{
 const {state,record,handoff,ask,prepare,restart,run}=setup(t);
 assert.equal(prepare(),'WAITING');
 assert.equal(state.published.length,1);
 const [request]=state.published;
 const {receipt,...review}=handoff;
 const {inventory,journalDigest,pair}=receipt.policy;
 const {epoch,since,expires}=state.fence;
 assert.deepEqual(request,{schema:1,policy:hash(receipt.policy),inventory,journalDigest,pair,epoch,since,expires,
  review,receiptDigest:hash(receipt)});
 restart();
 assert.equal(prepare(),'WAITING');
 assert.deepEqual(state.published.at(-1),request);
 state.record=record;
 assert.equal(prepare(),'READY');
 restart();
 const {message,proof}=record;
 assert.deepEqual(await run('review',{message},ask,()=>state.now),proof);
 restart();
 await assert.rejects(run('review',{message},ask,()=>state.now));
 assert.throws(prepare);
});

for(const pending of [false,true]){
 for(const action of ['window','review']){
  test(action+' cannot bypass '+(pending?'pending review':'handoff with a preloaded proof'),t=>{
   const {state,record,prepare,ask}=setup(t);
   if(pending)assert.equal(prepare(),'WAITING');
   state.record=record;
   if(action==='window')assert.throws(()=>ask('window',record.binding,randomUUID()));
   else assert.throws(()=>ask('review',{message:record.message}));
  });
 }
}

test('a ready record still requires an explicit live window before proof',t=>{
 const {state,record,prepare,ask}=setup(t);
 state.record=record;
 assert.equal(prepare(),'READY');
 assert.throws(()=>ask('review',{message:record.message}));
});

test('window nonces are single-use across provider restarts',t=>{
 const {state,record,prepare,ask,restart}=setup(t);
 assert.equal(prepare(),'WAITING');
 state.record=record;
 assert.equal(prepare(),'READY');
 const nonce=randomUUID();
 assert.deepEqual(ask('window',record.binding,nonce).body,record.window);
 restart();
 assert.throws(()=>ask('window',record.binding,nonce));
});

test('invalid handoffs never reach the independent reviewer',t=>{
 const {handoff,state,ask}=setup(t);
 for(const mutate of [
  r=>r.admin=true,r=>r.samples.reverse(),r=>r.samples.pop(),
  r=>r.samples[1]=r.samples[0],r=>r.samples[0]='unknown',
  r=>r.started=1299,r=>r.finished=1551,r=>r.finished=r.started,
  r=>r.binding.challenge=randomUUID(),r=>r.binding.evidence=hash('wrong'),
  r=>r.binding.inventory=hash('elsewhere'),r=>r.binding.journalDigest=hash('other'),
  r=>r.receipt.request.signature='0'.repeat(128),r=>delete r.receipt
 ]){
  const altered=structuredClone(handoff);
  mutate(altered);
  assert.throws(()=>ask('prepareReview',altered));
 }
 assert.throws(()=>ask('prepareReview',handoff,randomUUID()));
 assert.deepEqual(state.published,[]);
});

for(const [cause,change] of [
 ['owner replacement',({state})=>state.owner='broker-b'],
 ['fence loss during publication',({state})=>state.loseOwnerDuringPublish=true],
 ['revoked exclusivity',({state})=>state.fence.exclusive=false],
 ['expired window',({state})=>state.now=state.fence.expires],
 ['controller substitution',({handoff})=>handoff.binding.controller=hash('replacement')],
 ['adapter substitution',({handoff})=>handoff.binding.adapter=hash('other')],
 ['wrong proof',({state})=>state.record.proof.review='0'.repeat(128)],
 ['changed receipt',({state})=>state.record.receipt.recordedAt++]
]){
 test('pending review rejects '+cause,t=>{
  const f=setup(t);
  assert.equal(f.prepare(),'WAITING');
  f.state.record=structuredClone(f.record);
  const original=structuredClone({state:f.state,handoff:f.handoff});
  change(f);
  assert.throws(f.prepare);
  Object.assign(f.state,original.state);
  Object.assign(f.handoff,original.handoff);
  f.restart();
  assert.throws(f.prepare);
  assert.throws(()=>f.ask('window',f.record.binding,randomUUID()));
  assert.throws(()=>f.ask('review',{message:f.record.message}));
 });
}
