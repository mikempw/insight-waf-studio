import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const plan={author:'operator',target:'sandbox',requestId:'qualification',ha:'Standalone',
 version:'17.5.1.6',build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))};
const scope=readinessScope(plan);
const forward={expected:plan.baseline,change:plan.proposal};
const undo={expected:plan.expected,change:plan.inverse};
function setup(t){
 const dir=mkdtempSync(join(tmpdir(),'dispatch-'));
 const active=new Set(),writes=[];
 let at=500;
 const open=()=>{
  const db=openJournal(join(dir,'journal.sqlite'),{clock:()=>at});
  active.add(db);return db;
 };
 const journal=open();
 t.after(()=>{for(const db of active)db.close();rmSync(dir,{recursive:true,force:true})});
 function create(owner){
  let edited=false;
  const session=poolSession(plan,{
   inspect:()=>({running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
    ready:true,active:true,settled:true,version:plan.version,build:plan.build,ha:plan.ha}),
   probe:()=>({status:'PASS',servicePlan:plan.servicePlan,required:16,passed:16,failedAttempts:0}),
   apply(){writes.push('apply');edited=true;return {status:'CONFIRMED'}},
   inverse(){writes.push('inverse');edited=false;return {status:'CONFIRMED'}}
  },{journal:owner});
  return (op,seq,extras={})=>session.call('bigip_lab_pool_'+op,{scope,seq,...extras});
 }
 async function prime(owner=journal){
  const send=create(owner);
  await send('probe',1,{phase:'baseline'});
  await send('inspect',2);
  return send;
 }
 function begin(deadline=900){
  journal.approve(plan,'reviewer',1000);
  journal.begin(plan);
  journal.record(scope,'APPLYING',deadline);
 }
 return {journal,open,prime,begin,writes,set:n=>{at=n},close(){journal.close();active.delete(journal)}};
}

test('valid tool arguments cannot authorize a write without the journal lease',async t=>{
 for(const state of ['absent','approved','started','quarantined','cancelled','forged']){
  const {journal,prime,writes}=setup(t);
  if(state!=='absent')journal.approve(plan,'reviewer',1000);
  if(['started','quarantined','cancelled'].includes(state))journal.begin(plan);
  if(state==='quarantined'||state==='cancelled')journal.record(scope,state.toUpperCase());
  const send=await prime(state==='forged'?{...journal}:journal);
  await assert.rejects(send('apply',3,forward));
  assert.deepEqual(writes,[],state);
 }
});

test('post-inspection expiry, competing connections and reopen block forward dispatch',async t=>{
 for(const mode of ['proof','approval','second','restart']){
  const job=setup(t);
  job.begin(mode==='approval'?1200:900);
  if(mode==='restart')job.close();
  const send=await job.prime(['second','restart'].includes(mode)?job.open():job.journal);
  if(mode==='proof')job.set(900);
  if(mode==='approval')job.set(1000);
  await assert.rejects(send('apply',3,forward));
  assert.deepEqual(job.writes,[],mode);
 }
});

test('competing sessions cannot double-apply, and expired approval allows only authorized recovery',async t=>{
 for(const restoring of [false,true]){
  const job=setup(t);
  job.begin();
  const first=await job.prime(),second=await job.prime();
  await first('apply',3,forward);
  await assert.rejects(second('apply',3,forward));
  job.journal.record(scope,'APPLIED');
  await first('inspect',4);
  await first('probe',5,{phase:'changed'});
  await first('inspect',6);
  job.set(1200);
  if(restoring){
   job.journal.record(scope,'RESTORING');
   await first('inverse',7,undo);
   await assert.rejects(first('inverse',8,undo));
  }else await assert.rejects(first('inverse',7,undo));
  assert.deepEqual(job.writes,restoring?['apply','inverse']:['apply']);
 }
});

import {fixtures,confirmRecovery} from './rc56-recovery.mjs';
import {crashTrial} from './rc52-supervisor.mjs';
for(const failedRestart of [false,true])
test('supervisor restores with unrelated quarantine and '+(failedRestart?'failed':'successful')+' restart',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'dispatch-crash-')),db=join(dir,'journal.sqlite');
 const authority=fixtures(),journal=openJournal(db,authority),at=Date.now(),expires=at+60000;
 t.after(()=>{journal.close();rmSync(dir,{recursive:true,force:true})});
 const receipt={...plan,scope,fullBaseline:plan.baseline,at,expires,strict:true,
  state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
  unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
  reviewRequired:false,deploymentApproved:false};
 const other={...plan,target:'another'};
 journal.approve(other,'reviewer',expires);
 journal.record(journal.begin(other),'QUARANTINED');
 const unrelated=journal.pending();
 journal.approve(plan,'fixture-reviewer',expires);
 let edited=false;
 const writes=[];
 const transport={
  inspect:()=>({running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
   ready:true,active:true,settled:true,version:plan.version,build:plan.build,ha:plan.ha}),
  probe:()=>({status:'PASS',servicePlan:plan.servicePlan,required:16,passed:16,failedAttempts:0}),
  apply(){writes.push('apply');edited=true;return {status:'CONFIRMED'}},
  inverse(){writes.push('inverse');edited=false;return {status:'CONFIRMED'}}
 };
 // Simulate losing the second connection after the replacement exits.
 let reads=0;
 const monitor={
  pending(){
   if(++reads===2&&failedRestart) throw Error('Interrupted restart check');
   return journal.pending();
  },
  record:journal.record
 };
 const pending=crashTrial({plan,receipt,journal:monitor,recoveryKeys:authority.recoveryKeys},transport,db);
 if(failedRestart){
  await assert.rejects(pending,/Interrupted restart check/);
  assert.equal(edited,false);
  assert.deepEqual(writes,['apply','inverse']);
  assert.equal(journal.pending().find(row=>row.scope===scope).state,'QUARANTINED');
  return;
 }
 const trial=await pending;
 assert.equal(trial.status,'QUARANTINED');
 assert.deepEqual(writes,['apply','inverse']);
 assert.equal(edited,false);
 assert.equal(journal.pending().find(row=>row.scope===scope).state,'QUARANTINED');
 const result=await confirmRecovery(plan,db,authority,transport.inspect,async()=>{
  await new Promise(resolve=>setTimeout(resolve,5));
  return transport.probe();
 });
 assert.equal(result.status,'RECOVERED_FAILURE');
 assert.deepEqual(journal.pending(),unrelated);
});
