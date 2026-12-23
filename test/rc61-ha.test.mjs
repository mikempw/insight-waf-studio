import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {assessHaContinuity} from '../lib/ha-continuity.mjs';
import {rehearseFleet} from '../lib/fleet-rehearsal.mjs';
import recorded from './rc52-live.json' with {type:'json'};

test('RC.52 observed service recovery with request loss and a split election',()=>{
 assert.deepEqual(assessHaContinuity(recorded.ha),{
  status:'HOLD',attempts:32,failedAttempts:5,configurationRestored:true,serviceRecovered:true,
  establishedSessionsVerified:false,deploymentEnabled:false,
  blockers:['request_loss','heartbeat_timeout','dual_active','established_sessions_unobserved']
 });
});

function synthetic(){
 return {...structuredClone(recorded.ha),resumeRoles:['active','standby'],
  heartbeatGapSeconds:0.1,duringPause:'B'.repeat(32)};
}
test('successful fresh connections cannot attest to established sessions',()=>{
 const h=synthetic();
 const result=assessHaContinuity(h);
 assert.deepEqual(result.blockers,['established_sessions_unobserved']);
 assert.equal(result.status,'HOLD');
 assert.equal(result.deploymentEnabled,false);
});
test('synthetic faults distinguish handoff drift, missed traffic, peer and cleanup failures',()=>{
 for(const [code,edit] of [
  ['heartbeat_timeout',h=>h.heartbeatGapSeconds=3.1],
  ['no_active',h=>h.resumeRoles=['standby','standby']],
  ['request_loss',h=>h.duringPause='X'+h.duringPause.slice(1)],
  ['wrong_backend',h=>h.duringPause='A'+h.duringPause.slice(1)],
  ['peer_mismatch',h=>h.phases[3].matched=false],
  ['election_switched',h=>h.phases[4].roles=['standby','active']],
  ['inventory',h=>h.phases.at(-1).local[0]='0'.repeat(64)],
  ['unproven_change',h=>h.phases[2].local[1]=h.phases[1].local[1]],
  ['handoff_drift',h=>h.phases[3].local[1]='0'.repeat(64)],
  ['inverse_drift',h=>h.phases[5].digest='0'.repeat(64)],
  ['restored_traffic',h=>h.phases[5].samples='B'.repeat(16)],
  ['phase_traffic',h=>h.phases[3].samples='X'.repeat(16)]
 ]){
  const h=synthetic();
  edit(h);
  const r=assessHaContinuity(h);
  assert.ok(r.blockers.includes(code),code);
  assert.equal(r.status,'HOLD');
  if(code==='inverse_drift')assert.equal(r.configurationRestored,false);
  if(code==='restored_traffic')assert.equal(r.serviceRecovered,false);
 }
});
test('truncated, malformed or unrelated historical HA data cannot be scored',()=>{
 for(const edit of [h=>h.version='other',h=>h.duringPause='B',h=>h.timeoutSeconds=10,
  h=>h.heartbeatGapSeconds=NaN,h=>h.phases.reverse(),h=>h.phases.pop(),
  h=>h.phases[2].local.pop(),h=>delete h.phases[1].samples]){
  const h=synthetic();
  edit(h);
  assert.throws(()=>assessHaContinuity(h));
 }
});

// All signed inputs below are synthetic and have no association with either VE.
const reviewer=generateKeyPairSync('ed25519'),observer=generateKeyPairSync('ed25519');
const id=n=>String(n).repeat(64);
async function trial(phase,edit,encode=JSON.stringify){
 let now=1700000000000;
 const members=['first','second'].map(target=>({target,baseline:id(1),expected:id(2),
  profile:id(3),postProfile:id(4)}));
 const unit={group:'group',members,proposal:id(5),inverse:id(6),servicePlan:id(7),probeCount:32};
 const plan={requestId:'fixture',author:'operator',adapter:id(8),strategy:'ha',
  version:'17.5.1.6',build:'0.0.25',units:[unit]};
 const point=at=>({at,roles:['active','standby'],sync:'In Sync',ready:true,heartbeatGapMs:10,failedAttempts:0});
 let prior=point(now);
 return rehearseFleet({plan,runId:id(9),reviewer:'peer',reviewKey:reviewer.publicKey,
  observerKey:observer.publicKey,clock:()=>now,readEvidence(q){
   now+=50;
   const after=['POSTCHANGE','PREINVERSE'].includes(q.phase);
   const data=q.phase==='APPROVAL'?{purpose:'fleet-rehearsal',decision:'APPROVED',expires:now+30000}:
    q.phase==='QUALIFICATION'?{offline:'PASS',mcpd:'NATIVE_PASS',proposal:id(5),inverse:id(6),
     rollbackVerified:true,unresolved:0}:
    {confirmed:true,samples:[prior,point(now)],peers:members.map(({target},i)=>({
      target,role:i?'standby':'active',version:plan.version,build:plan.build,ready:true,locked:true,
      sync:'In Sync',settled:true,running:id(after?2:1),profile:id(after?4:3)})),
     service:{status:'PASS',required:32,passed:32,failedAttempts:0,plan:id(7)}};
   if(q.phase===phase)edit(data);
   if(data.samples)prior=point(now);
   const payload=(q.phase===phase?encode:JSON.stringify)([q,now,data]);
   const key=q.phase==='APPROVAL'?reviewer:observer;
   return {payload,signature:sign(null,Buffer.from(payload),key.privateKey).toString('hex')};
  }});
}

test('signed synthetic contradictions cannot hide inside otherwise passing fields',async()=>{
 assert.equal((await trial()).status,'REHEARSED');
 for(const [phase,edit,encode] of [
  ['QUALIFICATION',d=>d.blocked=true],
  ['APPROVAL',d=>d.revoked=true],
  ['PREFLIGHT',d=>d.peers[0].resumeRoles=['active','active']],
  ['PRECHANGE',d=>d.confirmed=false],
  ['POSTCHANGE',d=>d.service.duringPause='XXXXX'+'B'.repeat(27)],
  ['POSTCHANGE',()=>{},a=>JSON.stringify(a).replace('"confirmed":true','"confirmed":false,"confirmed":true')],
  ['PREINVERSE',d=>d.confirmed=false],
  ['POSTINVERSE',d=>d.peers[0].heartbeatGapSeconds=9.5],
  ['FINAL',d=>delete d.confirmed]
 ]){
  const result=await trial(phase,edit,encode);
  const early=['QUALIFICATION','APPROVAL','PREFLIGHT','PRECHANGE'].includes(phase);
  assert.equal(result.status,early?'BLOCKED':'QUARANTINED',phase);
  assert.equal(result.deploymentEnabled,false);
 }
});
