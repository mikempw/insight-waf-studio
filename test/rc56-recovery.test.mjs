import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';
import {fixtures} from './rc56-recovery.mjs';

const plan={requestId:'first',target:'ve',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter'].map((k,i)=>[k,String(i+1).repeat(64)]))};
function restart(t,pinned=true){
 const dir=mkdtempSync(join(tmpdir(),'rc56-'));
 const authority=fixtures(),db=join(dir,'journal.sqlite');
 let now=100;
 const clock=()=>now;
 const a=openJournal(db,{clock,...(pinned?authority:{})});
 const scope=a.approve(plan,'peer',110);
 a.begin(plan);a.record(scope,'APPLYING');a.close();
 const b=openJournal(db,{clock,...fixtures()});
 t.after(()=>{b.close();rmSync(dir,{recursive:true,force:true})});
 now=120;
 b.record(scope,'QUARANTINED');
 const view={running:plan.baseline,profile:plan.profile,version:plan.version,
  build:plan.build,ha:plan.ha,active:true,ready:true,settled:true};
 const observation={kind:'rc56-recovery',scope,target:plan.target,adapter:plan.adapter,
  challenge:b.recoveryChallenge(scope)?.challenge,started:125,finished:140,
  ownerFenced:true,exclusive:true,first:{...view,at:125},last:{...view,at:140},
  service:{servicePlan:plan.servicePlan,at:130,status:'PASS',required:16,passed:16,failedAttempts:0}};
 now=150;
 return {journal:b,authority,scope,observation,set:n=>now=n};
}

test('only the pre-pinned pair can confirm recovery, invalidating all older approvals for that target',t=>{
 const {journal:j,authority:a,observation:o,scope}=restart(t);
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
 assert.equal(j.approve(fresh,'peer',900),j.begin(fresh));
});
test('even signed observations cannot override drift, health, stale time or missing fences',t=>{
 const {journal:j,authority:a,observation:o,set}=restart(t);
 for(const mutate of [
  x=>x.first.running=plan.expected,x=>x.last.profile=plan.postProfile,x=>x.last.active=false,
  x=>x.last.ha='In Sync',x=>x.first.ready=false,x=>x.first.settled=false,x=>x.first.build='different',
  x=>x.challenge='other',x=>x.target='other',x=>x.scope='other',x=>x.adapter='other',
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
