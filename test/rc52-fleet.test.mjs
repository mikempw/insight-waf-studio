// Synthetic signed transcripts only. No network or device commands.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {fleetScope,replayLegacyFleet} from '../lib/fleet-rehearsal.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const operator=generateKeyPairSync('ed25519'), observer=generateKeyPairSync('ed25519');
const epoch=1730000000000;
function fleet(size){
 return {strategy:'rolling',version:'17.5.1.6',build:'0.0.25',requestId:'test-rollout',author:'test-maker',
  adapter:hash('adapter'),units:Array.from({length:size},(_,i)=>({
   group:'group-'+i,proposal:hash('forward-'+i),inverse:hash('inverse-'+i),servicePlan:hash('service-'+i),probeCount:8,
   members:['active','standby'].map(role=>{
    const target='ve-'+i+'-'+role;
    return {target,baseline:hash(target),expected:hash(target+'-changed'),
     profile:hash(target+'-profile'),postProfile:hash(target+'-new-profile')};
   })
  }))};
}

const changedPhases=new Set(['POSTCHANGE','HOLDPOINT','PREINVERSE','CANARY']);
async function run(size,mutate=()=>{}){
 const plan=fleet(size);
 const clock={now:epoch};
 let n=0;
 const result=await replayLegacyFleet({
  plan,runId:hash('test-'+size),reviewer:'test-reviewer',reviewKey:operator.publicKey,
  observerKey:observer.publicKey,clock:()=>clock.now,
  readEvidence(q){
   const unit=plan.units.find(x=>x.group===q.group);
   const changed=changedPhases.has(q.phase);
   const data=q.phase==='APPROVAL'?{purpose:'fleet-rehearsal',decision:'APPROVED',expires:epoch+600000}:
    q.phase==='QUALIFICATION'?{offline:'PASS',mcpd:'NATIVE_PASS',proposal:unit.proposal,
      inverse:unit.inverse,rollbackVerified:true,unresolved:0}:
    {confirmed:true,peers:unit.members.map((member,i)=>({
      ready:true,settled:true,locked:true,sync:'In Sync',role:i?'standby':'active',target:member.target,
      version:plan.version,build:plan.build,running:changed?member.expected:member.baseline,
      profile:changed?member.postProfile:member.profile})),
     service:{status:'PASS',required:8,passed:8,failedAttempts:0,plan:unit.servicePlan}};
   const challenge={...q};
   n++;
   mutate(q,data,clock,challenge,unit);
   const payload=JSON.stringify([challenge,clock.now,data]);
   const key=q.phase==='APPROVAL'?operator:observer;
   return {payload,signature:sign(null,Buffer.from(payload),key.privateKey).toString('hex')};
  }
 });
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.trace.length,n);
 return result;
}

test('64 HA groups complete rolling replay with every prior pair rechecked before expansion',async()=>{
 const result=await run(64);
 assert.equal(result.status,'REHEARSED');
 const names=fleet(64).units.map(u=>u.group);
 assert.deepEqual(result.applied,names);
 assert.deepEqual(result.restored,[...names].reverse());
 const gates=result.trace.filter(e=>['HOLDPOINT','PRECHANGE'].includes(e.phase));
 for(let i=0;i<names.length;i++){
  assert.deepEqual(gates.splice(0,i),names.slice(0,i).map(group=>({phase:'HOLDPOINT',group})));
  assert.deepEqual(gates.shift(),{phase:'PRECHANGE',group:names[i]});
 }
 assert.equal(gates.length,0);
 assert.throws(()=>fleetScope(fleet(65)));
 const overlap=fleet(64);
 overlap.units[63].members[1].target=overlap.units[0].members[0].target.toUpperCase();
 assert.throws(()=>fleetScope(overlap));
});

test('a failed probe at every rollout position recovers precisely the confirmed prefix',async()=>{
 const names=fleet(8).units.map(u=>u.group);
 for(let i=0;i<names.length;i++){
  const r=await run(8,(q,data)=>{
   if(q.phase==='POSTCHANGE'&&q.group===names[i])data.service.failedAttempts++;
  });
  assert.equal(r.status,'RECOVERED_FAILURE');
  assert.deepEqual(r.applied,names.slice(0,i+1));
  assert.deepEqual(r.restored,[...r.applied].reverse());
  assert.deepEqual(r.trace.filter(t=>t.phase==='FINAL').map(t=>t.group),names);
 }
});

test('HA election and sync changes, stale signatures and partial pair states stop every recovery boundary',async()=>{
 for(const phase of ['POSTCHANGE','HOLDPOINT','PREINVERSE','POSTINVERSE','FINAL']){
  for(const mutate of [
   d=>d.peers[0].role='standby', d=>d.peers[1].role='active',
   d=>d.peers.reverse(),d=>d.peers.pop(),d=>d.peers[1].sync='Changes Pending',
   d=>d.peers[1].locked=false,d=>d.peers[0].settled=false,
   (d,c,u)=>d.peers[1].running=changedPhases.has(phase)?u.members[1].baseline:u.members[1].expected,
   (d,c)=>c.sequence--,(d,c)=>c.group='group-0'
  ]){
   const r=await run(4,(q,data,clock,challenge,unit)=>{
    if(q.phase===phase&&q.group==='group-2')mutate(data,challenge,unit);
   });
   assert.equal(r.status,'QUARANTINED',phase);
   assert.deepEqual(r.trace.at(-1),{phase,group:'group-2'});
  }
 }
});

test('expired approval stops new work but still permits safe recovery',async()=>{
 const r=await run(8,(q,d,clock)=>{
  if(q.phase==='PRECHANGE'&&q.group==='group-3')clock.now+=600000;
 });
 assert.equal(r.status,'RECOVERED_FAILURE');
 assert.deepEqual(r.restored,['group-2','group-1','group-0']);
 assert.equal(r.trace.filter(t=>t.phase==='POSTCHANGE').length,3);
});

test('final fleet health requires contemporaneous samples across all restored peers',async()=>{
 for(const delay of [29999,30000]){
  const r=await run(8,(q,d,clock)=>{
   if(q.phase==='FINAL'&&q.group==='group-7')clock.now+=delay;
  });
  assert.equal(r.status,delay===30000?'QUARANTINED':'REHEARSED');
  assert.equal(r.restored.length,8);
 }
});

test('negative or regressing controller time at approval cannot admit the rollout',async()=>{
 const r=await run(4,(q,d,clock)=>{
  if(q.phase==='APPROVAL'){
   let count=0;
   Object.defineProperty(clock,'now',{get(){return ++count===3?epoch-1:epoch}});
  }
 });
 assert.equal(r.status,'BLOCKED');
 assert.deepEqual(r.applied,[]);
});

import live from './rc52-live.json' with {type:'json'};
test('observed automatic failover gaps and transient dual-active state must stop expansion',async()=>{
 const {duringPause,resumeRoles}=live.ha;
 const missed=[...duringPause].filter(x=>x==='X').length;
 assert.equal(missed,5);
 assert.equal(duringPause,'X'.repeat(5)+'B'.repeat(27));
 assert.deepEqual(resumeRoles,['active','active']);
 for(const dual of [false,true]){
  const r=await run(3,(q,d)=>{
   if(q.phase==='POSTCHANGE'&&q.group==='group-0'){
    if(dual)d.peers.forEach((peer,i)=>peer.role=resumeRoles[i]);
    else d.service.failedAttempts=missed;
   }
  });
  assert.equal(r.status,dual?'QUARANTINED':'RECOVERED_FAILURE');
  assert.ok(!r.applied.includes('group-1'));
 }
});
