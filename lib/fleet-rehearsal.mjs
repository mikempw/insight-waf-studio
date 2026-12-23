// Internal, read-only replay of signed rehearsal observations. Never route
// challenges to a write-capable transport. Keys and run ID come from the
// trusted controller. A replay has no authority to consume a deployment ticket.
import {createHash,verify,KeyObject} from 'node:crypto';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const id=s=>typeof s==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,126}$/.test(s);
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
function check(ok){if(!ok)throw Error('Invalid fleet rehearsal evidence')}
function fields(row,names){
 check(row&&Object.getPrototypeOf(row)===Object.prototype&&
   Object.keys(row).length===names.length&&names.every(n=>Object.hasOwn(row,n)));
 return names.map(n=>row[n]);
}
const memberFields=['target','baseline','expected','profile','postProfile'];
export function fleetScope(plan,requireContinuity=true){
 check(typeof requireContinuity==='boolean');
 const {requestId,author,adapter,version,build,strategy,units}=plan;
 fields(plan,['requestId','author','adapter','version','build','strategy','units']);
 check(id(requestId)&&id(author)&&digest(adapter)&&version==='17.5.1.6'&&build==='0.0.25');
 check(['ha','canary','rolling'].includes(strategy)&&Array.isArray(units)&&units.length<=64&&
   (strategy==='ha'?units.length===1:units.length>=2));
 const names=new Set();
 function unique(name){
  check(id(name)&&!names.has(name.toLowerCase()));
  names.add(name.toLowerCase());
 }
 const sequence=[];
 for(const unit of units){
  const [group,proposal,inverse,servicePlan,probeCount,members]=fields(unit,
    ['group','proposal','inverse','servicePlan','probeCount','members']);
  unique(group);
  check([proposal,inverse,servicePlan].every(digest)&&proposal!==inverse&&
    Number.isSafeInteger(probeCount)&&probeCount>0&&probeCount<=10000&&
    Array.isArray(members)&&[1,2].includes(members.length)&&(strategy!=='ha'||members.length===2));
  const peers=[];
  for(const member of members){
   const data=fields(member,memberFields);
   unique(data[0]);
   check(data.slice(1).every(digest)&&data[1]!==data[2]&&data[3]!==data[4]);
   peers.push(data);
  }
  sequence.push([group,proposal,inverse,servicePlan,probeCount,peers]);
 }
 return hash(JSON.stringify([requireContinuity?'rc56/ha-continuity':'rc50/ltm.pool.modify',requestId,author,adapter,version,build,strategy,sequence]));
}

const keyId=key=>{
 check(key instanceof KeyObject&&key.type==='public'&&key.asymmetricKeyType==='ed25519');
 return hash(key.export({type:'spki',format:'der'}));
};

// readEvidence returns {payload,signature}. payload is the exact signed JSON
// string of [challenge, timestampMs, observations]. Sequences are run-local.
export function rehearseFleet(options){
 return replay(options,true);
}
// Historical snapshot analysis only. Its signature scope is disjoint from
// current qualification. It cannot supply a continuity credential.
export function replayLegacyFleet(options){
 return replay(options,false);
}
async function replay({plan,runId,reviewer,reviewKey,observerKey,readEvidence,clock=Date.now},requireContinuity){
 const applied=[],restored=[],trace=[];
 const finish=status=>({status,applied,restored,trace,continuityRequired:requireContinuity===true,deploymentEnabled:false});
 let attempted=false;
 try{
  const p=structuredClone(plan);
  const scope=fleetScope(p,requireContinuity);
  check(digest(runId)&&id(reviewer)&&reviewer.toLowerCase()!==p.author.toLowerCase()&&
    keyId(reviewKey)!==keyId(observerKey));
  let last=0,deadline=0,watermark=0;
  const freshness=30000;
  function time(){
   const now=clock();
   check(Number.isSafeInteger(now)&&now>0&&now>=watermark);
   watermark=now;
   return now;
  }
  async function read(phase,unit){
   const challenge=Object.freeze({scope,runId,reviewer,sequence:trace.length,phase,group:unit?.group??null});
   trace.push({phase,group:challenge.group});
   const {payload,signature}=await readEvidence(challenge);
   const key=phase==='APPROVAL'?reviewKey:observerKey;
   check(typeof payload==='string'&&payload.length<65536&&typeof signature==='string'&&
     /^[0-9a-f]{128}$/.test(signature)&&verify(null,Buffer.from(payload),key,Buffer.from(signature,'hex')));
   const parts=JSON.parse(payload);
   // Reject duplicate keys and ambiguous encodings in signed evidence.
   check(JSON.stringify(parts)===payload);
   check(Array.isArray(parts)&&parts.length===3&&JSON.stringify(parts[0])===JSON.stringify(challenge));
   const [,at,data]=parts,now=time();
   check(Number.isSafeInteger(at)&&at>0&&at>=last&&at<=now&&now-at<freshness);
   last=at;
   return data;
  }
  // RC52 observed a heartbeat timeout at 3.1s, followed by a dual-active
  // report on rejoin. A stable final election cannot erase an earlier split.
  // Strict replay requires signed, contiguous observations from preflight.
  // A new election or rejoin requires a new qualification and run.
  const windows=new Map(),qualified=new Map();
  function continuity(unit,samples){
   const previous=windows.get(unit.group);
   if(samples===undefined&&!requireContinuity&&!previous)return {healthy:true,at:last};
   check(Array.isArray(samples)&&samples.length>=2&&samples.length<=128);
   let prior=previous?.at,healthy=true;
   const first=samples[0].at;
   check(Number.isSafeInteger(first)&&first>0&&time()-first<freshness);
   for(const [i,sample] of samples.entries()){
    const [at,roles,sync,ready,gap,failed]=fields(sample,
     ['at','roles','sync','ready','heartbeatGapMs','failedAttempts']);
    check(Number.isSafeInteger(at)&&at<=last&&Number.isSafeInteger(gap)&&gap>=0&&gap<3100);
    check(Array.isArray(roles)&&roles.length===2&&roles[0]==='active'&&roles[1]==='standby');
    check(sync==='In Sync'&&ready===true&&Number.isSafeInteger(failed)&&failed>=0);
    if(i===0&&previous)check(JSON.stringify(sample)===previous.boundary);
    else if(prior!==undefined)check(at>prior&&at-prior<3100);
    if((i>0||!previous)&&failed>0)healthy=false;
    prior=at;
   }
   check(prior===last);
   windows.set(unit.group,{at:last,boundary:JSON.stringify(samples.at(-1))});
   return {healthy,at:first};
  }
  async function observe(unit,phase){
   const data=await read(phase,unit);
   const {peers,service,confirmed,samples}=data;
   check(Object.keys(data).every(k=>['peers','service','confirmed','samples'].includes(k)));
   fields(service,['status','required','passed','failedAttempts','plan']);
   // Missing acknowledgements are recoverable only when inspecting the
   // post-change image. Every other observation must be confirmed.
   check(confirmed===true||(phase==='POSTCHANGE'&&confirmed===false));
   check(Array.isArray(peers)&&peers.length===unit.members.length);
   const pair=peers.length===2;
   check(pair||samples===undefined);
   const window=pair?continuity(unit,samples):{healthy:true,at:last};
   let before=true,after=true;
   for(const [i,expected] of unit.members.entries()){
    const x=peers[i];
    fields(x,['target','ready','settled','locked','role','sync','version','build','running','profile']);
    check(x.target===expected.target&&x.ready===true&&x.settled===true&&x.locked===true&&
     x.role===(pair?(i?'standby':'active'):'standalone')&&
     x.sync===(pair?'In Sync':'Standalone')&&x.version===p.version&&x.build===p.build);
    before&&=x.running===expected.baseline&&x.profile===expected.profile;
    after&&=x.running===expected.expected&&x.profile===expected.postProfile;
   }
   check(before||after);
   const healthy=window.healthy&&service?.plan===unit.servicePlan&&service.passed===unit.probeCount&&
     service.required===unit.probeCount&&service.failedAttempts===0&&service.status==='PASS';
   return {before,after,healthy,at:window.at,confirmed:confirmed===true};
  }
  let preflightStart;
  for(const unit of p.units){
   const evidence=await read('QUALIFICATION',unit);
   preflightStart??=last;
   qualified.set(unit.group,last);
   fields(evidence,['offline','mcpd','proposal','inverse','rollbackVerified','unresolved']);
   check(evidence.offline==='PASS'&&evidence.mcpd==='NATIVE_PASS'&&evidence.inverse===unit.inverse&&
     evidence.rollbackVerified===true&&evidence.proposal===unit.proposal&&evidence.unresolved===0);
   const state=await observe(unit,'PREFLIGHT');
   preflightStart=Math.min(preflightStart,state.at);
   check(state.before&&state.healthy);
  }
  const approval=await read('APPROVAL');
  fields(approval,['purpose','decision','expires']);
  deadline=approval.expires;
  check(approval.purpose==='fleet-rehearsal'&&approval.decision==='APPROVED'&&
   Number.isSafeInteger(deadline)&&deadline>time()&&deadline<=last+600000);
  const stack=[];
  let failed=false;
  rollout: for(const [i,unit] of p.units.entries()){
   // Check the oldest signed observation again at the decision point.
   // A slow sweep may have allowed an earlier healthy sample to expire.
   let sweepStart=i===0?preflightStart:undefined;
   for(const prior of stack){
    const state=await observe(prior,'HOLDPOINT');
    sweepStart=Math.min(sweepStart??state.at,state.at);
    check(state.after);
    if(!state.healthy){failed=true;break rollout}
   }
   try{
    const current=await observe(unit,'PRECHANGE');
    const now=time();
    check(current.before&&current.healthy&&now<deadline);
    check(now-current.at<freshness&&now-sweepStart<freshness&&now-qualified.get(unit.group)<freshness);
   }catch{failed=true;break}
   attempted=true;
   const next=await observe(unit,'POSTCHANGE');
   if(next.before){
    if(!next.healthy)return finish('QUARANTINED');
    failed=true;break;
   }
   applied.push(unit.group);
   stack.push(unit);
   if(!next.confirmed||!next.healthy){failed=true;break}
   if(i===0&&p.strategy==='canary'){
    const canary=await observe(unit,'CANARY');
    if(!canary.after)return finish('QUARANTINED');
    if(!canary.healthy){failed=true;break}
   }
  }
  // Never infer a safe inverse from a timeout, split pair or unrecognized
  // state. Stop at the first unconfirmed dependency and retain the trace.
  for(const unit of stack.reverse()){
   const prior=await observe(unit,'PREINVERSE');
   check(prior.after);
   // A service regression still requires recovery of the exact post-image.
   if(!prior.healthy)failed=true;
   const result=await observe(unit,'POSTINVERSE');
   check(result.before&&result.healthy&&result.confirmed);
   restored.push(unit.group);
  }
  if(!attempted)return finish('BLOCKED');
  // The entire restored fleet must still be fresh when the final peer
  // finishes. Checking the age only when each observation arrives is unsafe.
  let finalStart;
  for(const unit of p.units){
   const final=await observe(unit,'FINAL');
   finalStart=Math.min(finalStart??final.at,final.at);
   check(final.before&&final.healthy);
  }
  check(time()-finalStart<freshness);
  return finish(failed?'RECOVERED_FAILURE':'REHEARSED');
 }catch{return finish(attempted?'QUARANTINED':'BLOCKED')}
}
