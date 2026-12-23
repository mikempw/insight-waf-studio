import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {sessionScope} from '../lib/ha-session.mjs';
import {pairedScope} from '../lib/ha-paired.mjs';
import {historicalContinuity,pairedContinuity} from './rc88-continuity.mjs';
import recorded from './rc52-live.json' with {type:'json'};

// Disposable synthetic observers. Neither is a device or approval authority.
const observer=generateKeyPairSync('ed25519'),peer=generateKeyPairSync('ed25519');
const id=n=>createHash('sha256').update(String(n)).digest('hex');
function envelope(value,key){
 const payload=JSON.stringify(value);
 return {payload,signature:sign(null,Buffer.from(payload),key.privateKey).toString('hex')};
}
function fixture(tls=false){
 const epoch=1700000000000;
 const plan={requestId:'rc88-synthetic',author:'fixture',strategy:'ha',adapter:id('adapter'),
  version:'17.5.1.6',build:'0.0.25',units:[{group:'demo',proposal:id('change'),inverse:id('undo'),
   servicePlan:id('routing'),probeCount:32,members:['one','two'].map(target=>({target,
    baseline:id(target+'-base'),expected:id(target+'-changed'),profile:id('before'),postProfile:id('after')}))}]};
 const context={plan,runId:id('run'),connections:[id('stream1'),id('stream2')],
  boundaries:[0,16,48,64,80].map(n=>epoch+200*n),now:epoch+17000,
  observerKey:observer.publicKey,peerKey:peer.publicKey};
 if(tls)context.tls={servername:'echo.example.invalid',certificateSha256:id('certificate')};
 const slots=Array.from({length:80},(_,i)=>({sequence:i+1,
  phase:i<16?'BEFORE':i<48?'LOSS':i<64?'REJOIN':'RESTORED',sent:epoch+200*i,received:epoch+200*i+50}));
 const data={scope:sessionScope(context),at:epoch+16000,streams:context.connections.map(connection=>
  slots.map(slot=>({...slot,connection,event:'ACK'})))};
 const sessions=envelope(data,observer);
 const fresh={scope:pairedScope(context,sessions),at:data.at+1,samples:slots.map(slot=>({...slot,
  connection:id(slot.sequence),backend:slot.phase==='RESTORED'?'A':'B',
  roles:slot.phase==='BEFORE'?['active','standby']:slot.phase==='LOSS'?['fenced','active']:['standby','active'],
  sync:slot.phase==='LOSS'?'isolated':'in-sync'}))};
 return {context,sessions,data,fresh};
}
function check(result,status='HOLD'){
 assert.equal(result.status,status);
 for(const key of ['productionQualified','deploymentEnabled','reentryAuthorized'])assert.equal(result[key],false);
 assert.equal(result.blockers.length===0,status==='CONSISTENT');
 return result;
}

test('RC52 recovered traffic cannot erase the five failed attempts, timeout, dual active or missing sessions',()=>{
 const r=check(historicalContinuity());
 assert.equal(r.evidence,'RC.52');
 assert.deepEqual([r.attempts,r.failedAttempts,r.missedRequests],[32,5,[1,2,3,4,5]]);
 assert.deepEqual([r.heartbeatGapSeconds,r.timeoutSeconds,r.dualActiveAtRejoin],[9.5,3.1,true]);
 assert.equal(r.establishedSessionsVerified,false);
 assert.equal(r.configurationRestored,true);
 assert.equal(r.serviceRecovered,true);
 assert.deepEqual(r.blockers,['request_loss','heartbeat_timeout','dual_active','established_sessions_unobserved']);
 const {context,fresh}=fixture();
 check(pairedContinuity(context,recorded.sessions,envelope(fresh,peer)));
 const original=recorded.ha;
 try{
  recorded.ha={...original,duringPause:'B'.repeat(32)};
  assert.deepEqual(check(historicalContinuity()).blockers,['historical_record_changed']);
 }finally{recorded.ha=original}
});

test('two synthetic TCP or TLS streams correlate with every fresh attempt through handoff, rejoin and restore',()=>{
 for(const tls of [true,false]){
  const {context,sessions,fresh}=fixture(tls);
  const r=check(pairedContinuity(context,sessions,envelope(fresh,peer)),'CONSISTENT');
  assert.deepEqual(Object.keys(r.summary),['BEFORE','LOSS','REJOIN','RESTORED']);
  for(const [phase,count] of Object.entries({BEFORE:16,LOSS:32,REJOIN:16,RESTORED:16}))
   assert.deepEqual(r.summary[phase],{attempts:count,establishedExchanges:2*count,
    failedRequests:[],roleFailures:[],syncFailures:[]});
  check(historicalContinuity());
 }
});

test('synthetic replay preserves all 5/32 failures and the first dual-active rejoin despite final success',()=>{
 const {context,sessions,fresh}=fixture();
 for(const [i,backend] of [...recorded.ha.duringPause].entries())fresh.samples[16+i].backend=backend;
 fresh.samples[48].roles=recorded.ha.resumeRoles;
 const r=check(pairedContinuity(context,sessions,envelope(fresh,peer)));
 assert.deepEqual(r.summary.LOSS.failedRequests,[1,2,3,4,5]);
 assert.deepEqual(r.summary.REJOIN.roleFailures,[1]);
 assert.deepEqual(r.summary.RESTORED.failedRequests,[]);
 assert.deepEqual(r.blockers,['request_failed_or_misrouted','unexpected_roles']);
});

test('one missed attempt, failed election, unfenced peer or transient resync holds each interval',()=>{
 const {context,sessions,fresh}=fixture();
 for(const i of [0,15,16,47,48,63,64,79]){
  for(const [field,value,reason] of [
   ['backend','X','request_failed_or_misrouted'],['roles',['standby','standby'],'unexpected_roles'],
   ['roles',['active','active'],'unexpected_roles'],['sync','pending','unexpected_sync'],
   ['connection',context.connections[0],'reused_connection']]){
   const modified=structuredClone(fresh);
   modified.samples[i][field]=value;
   const r=check(pairedContinuity(context,sessions,envelope(modified,peer)));
   assert.ok(r.blockers.includes(reason));
  }
 }
 const changed=structuredClone(fresh);
 changed.samples[16].roles=['offline','active'];
 check(pairedContinuity(context,sessions,envelope(changed,peer)));
});

test('established traffic requires the original socket and every reply through rejoin',()=>{
 const {context,data,fresh}=fixture(true);
 const observed=envelope(fresh,peer);
 for(const i of [15,16,47,48,63,64])for(const event of ['TIMEOUT','RESET','CLOSED','RECONNECT']){
  const modified=structuredClone(data);
  Object.assign(modified.streams[1][i],{event,received:null});
  const r=check(pairedContinuity(context,envelope(modified,observer),observed));
  assert.deepEqual(r.blockers,[event.toLowerCase()]);
  assert.equal(r.summary,undefined);
 }
 data.streams[0][48].connection=id('replacement');
 assert.deepEqual(check(pairedContinuity(context,envelope(data,observer),observed)).blockers,['connection_changed']);
});

test('missing samples, stale, swapped or unbound observations produce no trusted attempt counts',()=>{
 const {context,data,sessions,fresh}=fixture();
 const observation=envelope(fresh,peer);
 const truncated=structuredClone(fresh);
 truncated.samples.splice(16,1);
 data.at++;
 for(const args of [[context,null,observation],[context,sessions,null],
  [context,sessions,envelope(truncated,peer)],[context,envelope(data,observer),observation],
  [context,observation,sessions],[{...context,now:context.now+30000},sessions,observation],
  [{...context,runId:id('other')},sessions,observation],
  [{...context,peerKey:context.observerKey},sessions,envelope(fresh,observer)]]){
  assert.equal(check(pairedContinuity(...args)).summary,undefined);
 }
});
