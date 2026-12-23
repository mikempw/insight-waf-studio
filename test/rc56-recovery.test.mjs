import {DatabaseSync} from 'node:sqlite';
import {inspectJournal} from '../lib/journal-integrity.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';
import {createApprovalInbox} from '../lib/approval-inbox.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {fixtures} from './rc56-recovery.mjs';

const plan={requestId:'first',target:'ve',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter'].map((k,i)=>[k,String(i+1).repeat(64)]))};
function restart(t,pinned=true){
 const dir=mkdtempSync(join(tmpdir(),'rc56-'));
 const authority=fixtures(),db=join(dir,'journal.sqlite');
 let now=100;
 const clock=()=>Array.isArray(now)?now.shift():now;
 const a=openJournal(db,{clock,...(pinned?authority:{})});
 const scope=a.approve(plan,'peer',110);
 a.begin(plan);a.record(scope,'APPLYING');a.close();
 const b=openJournal(db,{clock,...fixtures(),readFence:()=>authority.readFence()});
 t.after(()=>{b.close();rmSync(dir,{recursive:true,force:true})});
 now=120;
 b.record(scope,'QUARANTINED');
 const view={running:plan.baseline,profile:plan.profile,version:plan.version,
  build:plan.build,ha:plan.ha,active:true,ready:true,settled:true};
 const observation={kind:'rc56-recovery',scope,target:plan.target,adapter:plan.adapter,
  challenge:b.recoveryChallenge(scope)?.challenge,started:125,finished:140,
  ownerFenced:true,exclusive:true,first:{...view,at:125},last:{...view,at:140},
  service:{servicePlan:plan.servicePlan,at:130,status:'PASS',required:16,passed:16,failedAttempts:0}};
 observation.fence=authority.issueFence(observation,120);
 now=150;
 return {db,journal:b,authority,scope,observation,set:n=>now=n};
}

test('only the pre-pinned pair can confirm recovery, invalidating all older approvals for that target',t=>{
 const {journal:j,authority:a,observation:o,scope,set}=restart(t);
 const older={...plan,requestId:'queued',target:'VE'};
 const queued=j.approve(older,'peer',600);
 const other=j.approve({...older,target:'other'},'peer',600);
 const proof=a.attest(o,'peer',145);
 assert.throws(()=>j.reconcile(plan,fixtures().attest(o,'peer',145)));
 assert.throws(()=>j.reconcile(plan,a.attest(o,'wrong',145)));
 assert.throws(()=>j.reconcile(plan,{...proof,reviewedAt:146}));
 assert.equal(j.pending()[0].state,'QUARANTINED');
 assert.deepEqual(j.reconcile(plan,proof),{scope,status:'RECOVERED_FAILURE',deploymentEnabled:false});
 assert.equal(j.approval(queued).consumed,true);
 assert.equal(j.approval(other).consumed,false);
 assert.deepEqual(j.pending(),[]);
 assert.throws(()=>j.begin(older));
 assert.throws(()=>j.begin(plan));
 assert.throws(()=>j.reconcile(plan,proof));
 assert.deepEqual(j.history(scope).slice(-3).map(x=>x.event),['QUARANTINED','RECOVERY_CONFIRMED','RECOVERED_FAILURE']);
 const fresh={...plan,requestId:'fresh'};
 assert.throws(()=>j.approve(fresh,'peer',900));
 set(160);
 assert.equal(j.approve(fresh,'peer',900,155),j.begin(fresh,155));
});
test('even signed observations cannot override drift, health, stale time or missing fences',t=>{
 const {journal:j,authority:a,observation:o,set}=restart(t);
 for(const mutate of [
  x=>x.first.running=plan.expected,x=>x.last.profile=plan.postProfile,x=>x.last.active=false,
  x=>x.last.ha='In Sync',x=>x.first.ready=false,x=>x.first.settled=false,x=>x.first.build='different',
  x=>x.challenge='other',x=>x.target='other',x=>x.scope='other',x=>x.adapter='other',
  x=>delete x.fence,x=>x.fence.expires++,x=>x.fence.signature='a'.repeat(128),
  x=>x.fence.epoch='c'.repeat(64),x=>x.first.standby=true,x=>x.service.failures=1,
  x=>x.ownerFenced=false,x=>x.exclusive=false,x=>x.service.failedAttempts++,
  x=>x.service.passed--,x=>x.service.servicePlan='other',x=>x.service.at=122,
  x=>x.first.at=x.started=119,x=>x.last.at=x.finished=146]){
  const bad=structuredClone(o);mutate(bad);
  assert.throws(()=>j.reconcile(plan,a.attest(bad,'peer',145)));
 }
 set(o.started+30000);
 assert.throws(()=>j.reconcile(plan,a.attest(o,'peer',145)));
 assert.equal(j.pending()[0].state,'QUARANTINED');
});
test('legacy quarantine cannot be unlocked retroactively',t=>{
 const {journal:j,authority:a,observation:o,scope}=restart(t,false);
 assert.equal(j.recoveryChallenge(scope),null);
 assert.throws(()=>j.reconcile(plan,a.attest(o,'peer',145)));
 assert.equal(j.pending()[0].state,'QUARANTINED');
});

test('a pending request cannot outlive a recovery boundary across case aliases',t=>{
 const {journal:j,authority:a,observation:o,scope,set}=restart(t);
 assert.deepEqual(j.recoveryPlan(scope),plan);
 const p={...plan,target:'VE',requestId:'pending'},id=readinessScope(p);
 const r={...p,scope:id,fullBaseline:p.baseline,at:125,expires:600,strict:true,
  state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
  unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
  reviewRequired:false,deploymentApproved:false};
 let now=145;
 const inbox=()=>createApprovalInbox({journal:j,clock:()=>now});
 const old=inbox(),author={user:p.author,role:'operator'};
 old.submit(author,p,r);
 j.reconcile(plan,a.attest(o,'peer',145));
 set(160);now=160;
 assert.throws(()=>old.approve({user:'peer',role:'admin'},{scope:id}),/New assessment/);
 for(const at of [125,150])assert.throws(()=>inbox().submit(author,p,{...r,at}));
 j.approve(p,'peer',600,155);
 assert.throws(()=>j.begin(p,125),/New assessment/);
 assert.equal(j.begin(p,155),id);
});

test('lease revocation before commit rolls back every recovery record',t=>{
 const {journal:j,authority:a,observation:o,scope}=restart(t);
 const active=a.readFence();
 let calls=0;
 a.readFence=()=>++calls===1?active:{...active,activeEpoch:'e'.repeat(64)};
 assert.throws(()=>j.reconcile(plan,a.attest(o,'peer',145)));
 assert.equal(calls,2);
 assert.equal(j.history(scope).at(-1).event,'QUARANTINED');
 assert.equal(j.recoveryChallenge(scope).challenge,o.challenge);
});

test('a saved reconciliation must retain valid signatures, plan and observation times',t=>{
 const {db,journal:j,authority:a,observation:o}=restart(t);
 j.reconcile(plan,a.attest(o,'peer',145));
 const snapshot=new DatabaseSync(db);
 try{
  snapshot.exec('BEGIN');
  inspectJournal(snapshot);
  for(const sql of [
   "UPDATE recovery_authorities SET evidence='{}'",
   "UPDATE recovery_authorities SET evidence=json_set(evidence,'$.approved',1)",
   "UPDATE recovery_authorities SET evidence=json_set(evidence,'$.reviewedAt',146)",
   "UPDATE recovery_authorities SET held=119",
   "UPDATE recovery_plans SET plan='{}'",
   "DELETE FROM recovery_plans"
  ]){
   snapshot.exec('SAVEPOINT fault');
   snapshot.exec(sql);
   assert.throws(()=>inspectJournal(snapshot));
   snapshot.exec('ROLLBACK TO fault; RELEASE fault');
  }
 }finally{snapshot.close()}
});

for(const expired of [true,false])test('final time is durable after '+(expired?'rejected':'successful')+' recovery',t=>{
 const {db,journal:j,authority:a,observation:o,set}=restart(t);
 const end=expired?o.fence.expires:160;
 const proof=a.attest(o,'peer',145);
 set([150,end]);
 if(expired)assert.throws(()=>j.reconcile(plan,proof));
 else{
  assert.equal(j.reconcile(plan,proof).status,'RECOVERED_FAILURE');
  assert.equal(j.recoveryBoundary(plan.target),end);
 }
 const other=openJournal(db,{clock:()=>end-1});
 try{
  assert.throws(()=>other.approve({...plan,requestId:'new',target:'other'},'peer',end+100),/backward/);
  assert.equal(other.pending().length,expired?1:0);
 }finally{other.close()}
});
