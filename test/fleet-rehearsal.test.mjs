import {test} from 'node:test';
import assert from 'node:assert/strict';
import {sign,generateKeyPairSync} from 'node:crypto';
import {fleetScope,replayLegacyFleet} from '../lib/fleet-rehearsal.mjs';
import traffic from './rc49-traffic.json' with {type:'json'};

const now=1700000000000;
const observer=generateKeyPairSync('ed25519'),review=generateKeyPairSync('ed25519');
const member=target=>({target,baseline:'1'.repeat(64),expected:'2'.repeat(64),
 profile:'3'.repeat(64),postProfile:'4'.repeat(64)});
const group=(name,...targets)=>({group:name,members:targets.map(member),proposal:'5'.repeat(64),
 inverse:'6'.repeat(64),servicePlan:'7'.repeat(64),probeCount:16});
const plan={requestId:'t1',author:'maker',version:'17.5.1.6',build:'0.0.25',strategy:'canary',
 adapter:'8'.repeat(64),units:[group('a','east','west'),group('b','north'),group('c','south')]};

// Synthetic identities and election reports. The captured HTTP samples are
// standalone observations, never live HA or multi-device evidence.
function sample(row,phase){
 const key=['POSTCHANGE','CANARY','PREINVERSE','HOLDPOINT'].includes(phase)?'CHANGED':
  ['FINAL','POSTINVERSE'].includes(phase)?'REVERTED':'BEFORE';
 const want=key==='CHANGED'?'B':'A';
 const hits=row.samples[key].slice(-2).join('').split('').filter(v=>v===want).length;
 return {plan:'7'.repeat(64),passed:hits,required:16,failedAttempts:16-hits,status:hits===16?'PASS':'FAIL'};
}
async function run(edit=()=>{},custom={}){
 const inputs={plan,runId:'9'.repeat(64),reviewer:'peer',reviewKey:review.publicKey,
  observerKey:observer.publicKey,clock:()=>now,...custom};
 return replayLegacyFleet({...inputs,readEvidence(q){
  const unit=inputs.plan.units.find(u=>u.group===q.group);
  const changed=['POSTCHANGE','CANARY','PREINVERSE','HOLDPOINT'].includes(q.phase);
  const data=q.phase==='APPROVAL'?{decision:'APPROVED',purpose:'fleet-rehearsal',expires:now+60000}:
   q.phase==='QUALIFICATION'?{offline:'PASS',mcpd:'NATIVE_PASS',rollbackVerified:true,
    proposal:unit.proposal,inverse:unit.inverse,unresolved:0}:
   {confirmed:true,peers:unit.members.map((m,i)=>({target:m.target,ready:true,locked:true,settled:true,
    version:plan.version,build:plan.build,role:unit.members.length===1?'standalone':i?'standby':'active',
    sync:unit.members.length===1?'Standalone':'In Sync',running:changed?m.expected:m.baseline,
    profile:changed?m.postProfile:m.profile})),service:sample(traffic[0],q.phase)};
  const env={challenge:{...q},at:now,key:q.phase==='APPROVAL'?review:observer};
  edit(q,data,env);
  const payload=JSON.stringify([env.challenge,env.at,data]);
  return {payload,signature:sign(null,Buffer.from(payload),env.key.privateKey).toString('hex')};
 }});
}

test('signed simulated HA, rolling and canary paths require reverse verification',async()=>{
 for(const strategy of ['ha','canary','rolling']){
  const units=strategy==='ha'?plan.units.slice(0,1):plan.units;
  const r=await run(undefined,{plan:{...plan,strategy,units}});
  assert.equal(r.status,'REHEARSED');
  assert.equal(r.deploymentEnabled,false);
  assert.deepEqual(r.applied,units.map(u=>u.group));
  assert.deepEqual(r.restored,[...r.applied].reverse());
  assert.equal(r.trace.filter(t=>t.phase==='CANARY').length,strategy==='canary'?1:0);
  assert.equal(r.trace.filter(t=>t.phase==='FINAL').length,units.length);
 }
});
test('controlled 503 samples halt expansion and unwind the affected prefix',async()=>{
 for(const [phase,group] of [['CANARY','a'],['POSTCHANGE','b']]){
  const r=await run((q,d)=>{if(q.phase===phase&&q.group===group)d.service=sample(traffic[1],phase)});
  assert.equal(r.status,'RECOVERED_FAILURE');
  assert.deepEqual(r.restored,group==='b'?['b','a']:['a']);
  assert.ok(!r.trace.some(t=>t.group==='c'&&t.phase==='PRECHANGE'));
 }
});
test('mixed startup samples cannot count as healthy canary evidence',async()=>{
 const r=await run((q,d)=>{if(q.phase==='CANARY')d.service.failedAttempts=traffic[0].samples.BEFORE.join('').split('B').length-1});
 assert.equal(r.status,'RECOVERED_FAILURE');
 assert.deepEqual(r.applied,['a']);
});
test('identity, replay, stale observations, authorization and preflight drift block changes',async()=>{
 for(const custom of [{reviewer:'MAKER'},{reviewKey:observer.publicKey},{runId:'bad'}])
  assert.equal((await run(undefined,custom)).status,'BLOCKED');
 for(const [phase,mutate] of [
  ['QUALIFICATION',d=>d.rollbackVerified=false],['QUALIFICATION',d=>d.unresolved=1],
  ['PREFLIGHT',d=>d.peers[1].role='active'],['PREFLIGHT',d=>d.peers[0].sync='Pending'],
  ['PREFLIGHT',d=>d.peers[1].profile='a'.repeat(64)],['PRECHANGE',d=>d.peers[0].locked=false],
  ['APPROVAL',(d,e)=>e.key=observer],['APPROVAL',d=>d.expires=now],
  ['APPROVAL',d=>d.purpose='deployment'],['APPROVAL',(d,e)=>e.at=now-30000],
  ['APPROVAL',(d,e)=>e.challenge.sequence--],['APPROVAL',(d,e)=>e.challenge.runId='0'.repeat(64)]
 ]){
  const r=await run((q,d,e)=>{if(q.phase===phase)mutate(d,e)});
  assert.equal(r.status,'BLOCKED',phase);
  assert.deepEqual(r.applied,[]);
 }
});
test('ambiguous outcomes and failed recovery retain quarantine',async()=>{
 for(const [phase,mutate] of [
  ['POSTCHANGE',d=>d.peers[1].role='active'],['POSTCHANGE',d=>d.peers[1].running='1'.repeat(64)],
  ['POSTCHANGE',()=>{throw Error()}],['PREINVERSE',d=>d.peers[0].settled=false],
  ['POSTINVERSE',d=>d.service.failedAttempts=1],['FINAL',d=>d.peers[0].ready=false]
 ]){
  const r=await run((q,d)=>{if(q.phase===phase&&q.group==='a')mutate(d)});
  assert.equal(r.status,'QUARANTINED',phase);
  assert.equal(r.deploymentEnabled,false);
 }
});
test('order, duplicate targets and profile changes cannot share authorization',()=>{
 const scope=fleetScope(plan);
 assert.notEqual(fleetScope({...plan,units:[...plan.units].reverse()}),scope);
 const changed=structuredClone(plan);
 changed.units[0].members[0].postProfile='0'.repeat(64);
 assert.notEqual(fleetScope(changed),scope);
 changed.units[1].members[0].target='EAST';
 assert.throws(()=>fleetScope(changed));
});

test('lost acknowledgements and failed holdpoints cannot advance a rolling plan',async()=>{
 for(const phase of ['POSTCHANGE','HOLDPOINT']){
  const r=await run((q,d)=>{
   if(q.phase!==phase)return;
   if(phase==='POSTCHANGE')d.confirmed=false;
   else d.service.status='FAIL';
  });
  assert.equal(r.status,'RECOVERED_FAILURE');
  assert.deepEqual(r.applied,['a']);
  assert.deepEqual(r.restored,['a']);
 }
 const unknown=await run((q,d)=>{if(q.phase==='POSTINVERSE')d.confirmed=false});
 assert.equal(unknown.status,'QUARANTINED');
 assert.deepEqual(unknown.restored,[]);
});

test('unhealthy pre-inverse traffic cannot erase a failure or prevent confirmed rollback',async()=>{
 const result=await run((q,data)=>{
  if(q.phase==='PREINVERSE'&&q.group==='b')data.service=sample(traffic[1],q.phase);
 });
 assert.equal(result.status,'RECOVERED_FAILURE');
 assert.deepEqual(result.restored,['c','b','a']);
 assert.equal(result.deploymentEnabled,false);
});

test('a stale first holdpoint blocks expansion and unwinds confirmed peers',async()=>{
 for(const elapsed of [29999,30000]){
  let time=now;
  const result=await run((q,data,env)=>{
   if(q.phase==='HOLDPOINT'&&q.group==='b')time+=elapsed;
   env.at=time;
  },{clock:()=>time});
  const stale=elapsed===30000;
  assert.equal(result.status,stale?'RECOVERED_FAILURE':'REHEARSED');
  assert.deepEqual(result.restored,stale?['b','a']:['c','b','a']);
  assert.equal(result.trace.some(q=>q.phase==='POSTCHANGE'&&q.group==='c'),!stale);
 }
});

test('a slow qualification sweep cannot clear the first change',async()=>{
 let time=now;
 const result=await run((q,data,env)=>{
  if(q.phase==='PREFLIGHT'&&q.group==='c')time+=30000;
  env.at=time;
 },{clock:()=>time});
 assert.equal(result.status,'BLOCKED');
 assert.deepEqual(result.applied,[]);
});
