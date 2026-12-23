import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {fleetScope,rehearseFleet,replayLegacyFleet} from '../lib/fleet-rehearsal.mjs';

// Synthetic only. The failure sequence models the RC52 pause, 5 missed
// attempts, 27 successful attempts, 9.5s heartbeat gap and dual-active rejoin.
const hash=s=>createHash('sha256').update(s).digest('hex');
const review=generateKeyPairSync('ed25519'),observer=generateKeyPairSync('ed25519');
const plan={requestId:'test',author:'author',adapter:hash('adapter'),strategy:'ha',
 version:'17.5.1.6',build:'0.0.25',units:[{
  group:'pair',proposal:hash('proposal'),inverse:hash('inverse'),servicePlan:hash('service'),probeCount:32,
  members:['east','west'].map(target=>({target,baseline:hash(target),expected:hash(target+'-after'),
    profile:hash(target+'-base-profile'),postProfile:hash(target+'-new-profile')}))
 }]};
const point=at=>({at,roles:['active','standby'],sync:'In Sync',ready:true,heartbeatGapMs:100,failedAttempts:0});
async function run(edit=()=>{},strict=true){
 let now=1700000000000;
 const [unit]=plan.units;
 let boundary=point(now-100);
 return (strict?rehearseFleet:replayLegacyFleet)({plan,runId:hash('run'),reviewer:'peer',reviewKey:review.publicKey,observerKey:observer.publicKey,
  clock:()=>now,readEvidence(q){
   now+=500;
   const after=['POSTCHANGE','PREINVERSE'].includes(q.phase);
   const data=q.phase==='APPROVAL'?{purpose:'fleet-rehearsal',decision:'APPROVED',expires:now+600000}:
    q.phase==='QUALIFICATION'?{offline:'PASS',mcpd:'NATIVE_PASS',proposal:unit.proposal,inverse:unit.inverse,
      rollbackVerified:true,unresolved:0}:
    {peers:unit.members.map((m,i)=>({target:m.target,ready:true,settled:true,locked:true,
      role:i?'standby':'active',sync:'In Sync',version:plan.version,build:plan.build,
      running:after?m.expected:m.baseline,profile:after?m.postProfile:m.profile})),
     confirmed:true,service:{status:'PASS',required:32,passed:32,failedAttempts:0,plan:unit.servicePlan},
     samples:[boundary,point(now-250),point(now)]};
   edit(q.phase,data);
   if(data.samples)boundary=structuredClone(data.samples.at(-1));
   const payload=JSON.stringify([q,now,data]);
   const issuer=q.phase==='APPROVAL'?review:observer;
   return {payload,signature:sign(null,Buffer.from(payload),issuer.privateKey).toString('hex')};
  }});
}

test('strict HA evidence has a distinct signature scope and requires complete windows',async()=>{
 assert.equal(fleetScope(plan),fleetScope(plan,true));
 assert.notEqual(fleetScope(plan),fleetScope(plan,false));
 const pass=await run();
 assert.equal(pass.status,'REHEARSED');
 assert.equal(pass.deploymentEnabled,false);
 assert.equal(pass.continuityRequired,true);
 for(const phase of ['PREFLIGHT','PRECHANGE','POSTCHANGE','PREINVERSE','POSTINVERSE','FINAL']){
  const result=await run((name,data)=>{if(name===phase)delete data.samples});
  assert.equal(result.status,['PREFLIGHT','PRECHANGE'].includes(phase)?'BLOCKED':'QUARANTINED',phase);
 }
});

test('transient split or rejoins cannot be hidden by a final healthy pair',async()=>{
 for(const mutation of [
  x=>x.roles=['active','active'],x=>x.roles=['standby','standby'],x=>x.roles.reverse(),
  x=>x.sync='Changes Pending',x=>x.ready=false,x=>x.heartbeatGapMs=9500,
  x=>x.heartbeatGapMs=3100,x=>x.heartbeatGapMs=-1
 ]){
  for(const phase of ['POSTCHANGE','PREINVERSE','POSTINVERSE','FINAL']){
   const r=await run((name,d)=>{if(name===phase)mutation(d.samples[1])});
   assert.equal(r.status,'QUARANTINED');
   assert.equal(r.trace.at(-1).phase,phase);
  }
 }
});

test('lost requests remain a failure even if later probes succeeded',async()=>{
 const responses='XXXXX'+'B'.repeat(27);
 for(const phase of ['POSTCHANGE','PREINVERSE']){
  const result=await run((name,d)=>{
   if(name===phase)d.samples[2].failedAttempts=responses.split('X').length-1;
  });
  assert.equal(result.status,'RECOVERED_FAILURE');
  assert.deepEqual(result.restored,['pair']);
 }
});

test('signed but stale, gapped, conflicting and out-of-order samples are rejected',async()=>{
 for(const mutate of [
  s=>s[0].at++, s=>s[0].failedAttempts++, s=>s[1].at=s[0].at,
  s=>s[2].at--, s=>s[1].at+=1000, s=>s.reverse(),s=>s.splice(1,2),
  s=>s[1].failedAttempts=-1,s=>s[1].failedAttempts=NaN
 ]){
  const r=await run((phase,d)=>{if(phase==='POSTCHANGE')mutate(d.samples)});
  assert.equal(r.status,'QUARANTINED');
 }
 const stale=await run((phase,d)=>{if(phase==='PREFLIGHT')d.samples[0].at-=30000});
 assert.equal(stale.status,'BLOCKED');
 const gap=await run((phase,d)=>{if(phase==='PREFLIGHT')d.samples[0].at=d.samples[1].at-3100});
 assert.equal(gap.status,'BLOCKED');
});

test('a snapshot replay cannot drop continuity once it starts or ignore signed fault summaries',async()=>{
 for(const mutate of [d=>delete d.samples,d=>d.resumeRoles=['active','active'],d=>d.duringPause='XXXXX']){
  const r=await run((phase,d)=>{if(phase==='POSTCHANGE')mutate(d)},false);
  assert.equal(r.status,'QUARANTINED');
 }
});
