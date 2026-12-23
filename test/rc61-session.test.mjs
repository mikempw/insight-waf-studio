import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {assessSessions,sessionScope} from '../lib/ha-session.mjs';
import {fleetScope} from '../lib/fleet-rehearsal.mjs';
import recorded from './rc52-live.json' with {type:'json'};

const observer=generateKeyPairSync('ed25519');
const id=n=>n.toString(16).repeat(64);
const epoch=1700000000000;
const plan={strategy:'ha',requestId:'session-test',author:'tester',adapter:id(1),version:'17.5.1.6',
 build:'0.0.25',units:[{group:'lab',proposal:id(2),inverse:id(3),servicePlan:id(4),probeCount:32,
 members:['east','west'].map(target=>({target,baseline:id(5),expected:id(6),profile:id(7),postProfile:id(8)}))}]};
function fixture(count=2){
 const context={plan,runId:id(9),connections:Array.from({length:count},(_,i)=>id(i)),
  boundaries:[0,16,48,64,80].map(i=>epoch+i*200),observerKey:observer.publicKey,now:epoch+17000};
 const streams=context.connections.map(connection=>Array.from({length:80},(_,i)=>({
  phase:i<16?'BEFORE':i<48?'LOSS':i<64?'REJOIN':'RESTORED',sequence:i+1,connection,
  sent:epoch+i*200,received:epoch+i*200+60,event:'ACK'
 })));
 return {context,data:{scope:sessionScope(context),at:epoch+16000,streams}};
}
function signed(data,transform=s=>s){
 const payload=transform(JSON.stringify(data));
 return {payload,signature:sign(null,Buffer.from(payload),observer.privateKey).toString('hex')};
}
function held(result,code='invalid_or_missing_session_evidence'){
 assert.equal(result.status,'HOLD');
 assert.ok(result.blockers.includes(code),code);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.reentryAuthorized,false);
}

test('RC.52 response counts cannot prove any established connection survived',()=>{
 const {context}=fixture();
 held(assessSessions(context,recorded.ha));
 held(assessSessions(context,undefined));
});
test('signed synthetic streams cover every phase but confer no authority',()=>{
 for(const n of [1,2,16]){
  const {context,data}=fixture(n);
  assert.deepEqual(assessSessions(context,signed(data)),{status:'CONSISTENT',
   deploymentEnabled:false,reentryAuthorized:false,connections:n,observations:n*80,blockers:[]});
 }
});
test('synthetic disconnects and socket changes survive later successes on both streams',()=>{
 for(const i of [0,15,16,47,48,63,64,79]){
  for(const event of ['RECONNECT','RESET','TIMEOUT','CLOSED','IDENTITY']){
   const {context,data}=fixture();
   const sample=data.streams[1][i];
   if(event==='IDENTITY')sample.connection=id(11);
   else Object.assign(sample,{event,received:null});
   held(assessSessions(context,signed(data)),event==='IDENTITY'?'connection_changed':event.toLowerCase());
  }
 }
});
test('reject missing phases, gaps, reordered connections, duplicate and contradictory measurements',()=>{
 for(const mutate of [
  d=>d.streams.pop(),d=>d.streams[0].splice(47,1),
  (d,s)=>s[48].sequence=48,(d,s)=>s[48].phase='LOSS',(d,s)=>s[16].event='RESET',
  (d,s)=>s[16].failedAttempts=1,(d,s)=>s[64].received=null,
  (d,s)=>s[17].sent=s[16].sent,(d,s)=>s[16].received=s[17].sent+1,
  (d,s)=>s[48].sent--,(d,s)=>s[47].received=s[48].sent,
  (d,s)=>s[16].received=s[16].sent-1,d=>d.at--,d=>d.at+=1001,
  d=>d.scope[0]='rc56/ha-continuity',d=>d.scope[1]=fleetScope(plan,false)
 ]){
  const {context,data}=fixture();
  mutate(data,data.streams[0]);
  held(assessSessions(context,signed(data)));
 }
 const {context,data}=fixture();
 held(assessSessions(context,signed({...data,streams:[...data.streams].reverse()})),'connection_changed');
 held(assessSessions(context,signed(data,s=>s.replace('"event":"ACK"','"event":"RESET","event":"ACK"'))));
});
test('signed stream binds the controller clock, observer, connection inventory and run',()=>{
 const {context,data}=fixture();
 const envelope=signed(data);
 for(const patch of [
  {runId:id(11)},{connections:[id(1),id(1)]},{connections:[id(0),id(4)]},
  {plan:{...plan,requestId:'other'}},{boundaries:context.boundaries.map(t=>t+1)},
  {now:data.at+30000},{now:data.at-1},{observerKey:generateKeyPairSync('ed25519').publicKey}
 ])held(assessSessions({...context,...patch},envelope));
 held(assessSessions(context,{...envelope,signature:'0'.repeat(128)}));
});
test('long observation gaps and late replies across the pause fail closed',()=>{
 for(const delay of [400,401,402,601]){
  const {context,data}=fixture(1);
  const extra=delay-200;
  for(let i=16;i<80;i++){
   data.streams[0][i].sent+=extra;
   data.streams[0][i].received+=extra;
  }
  data.streams[0][15].received=data.streams[0][15].sent+delay-1;
  context.boundaries=context.boundaries.map((t,i)=>i?t+extra:t);
  data.scope=sessionScope(context);
  data.at+=extra;
  const result=assessSessions(context,signed(data));
  if(delay>600)held(result);
  else if(delay>401)held(result,'late_response');
  else assert.equal(result.status,'CONSISTENT');
 }
});
