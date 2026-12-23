import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {assessSessions,sessionScope} from '../lib/ha-session.mjs';
import {pairedScope,assessPair} from '../lib/ha-paired.mjs';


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
function signed(data,key=observer){
 const payload=JSON.stringify(data);
 return {payload,signature:sign(null,Buffer.from(payload),key.privateKey).toString('hex')};
}

const peer=generateKeyPairSync('ed25519');
function trial(tls=false){
 const {context,data}=fixture();
 context.peerKey=peer.publicKey;
 if(tls)context.tls={servername:'lab.example.invalid',certificateSha256:id(6)};
 data.scope=sessionScope(context);
 const sessions=signed(data);
 const samples=data.streams[0].map(({phase,sequence,sent,received})=>({
  phase,sequence,sent,received,connection:sequence.toString(16).padStart(64,'0'),
  backend:phase==='RESTORED'?'A':'B',
  roles:phase==='BEFORE'?['active','standby']:phase==='LOSS'?['fenced','active']:['standby','active'],
  sync:phase==='LOSS'?'isolated':'in-sync'
 }));
 const fresh={scope:pairedScope(context,sessions),at:data.at+10,samples};
 return {context,data,sessions,fresh};
}
test('pair two distinct synthetic observers with TCP and TLS streams',()=>{
 for(const tls of [true,false]){
  const {context,sessions,fresh}=trial(tls);
  assert.deepEqual(assessPair(context,sessions,signed(fresh,peer)),{
   status:'CONSISTENT',freshRequests:80,establishedExchanges:160,blockers:[],
   productionQualified:false,deploymentEnabled:false,reentryAuthorized:false});
 }
});
test('hold even when just one fresh request or role observation fails',()=>{
 for(const i of [0,15,16,47,48,63,64,79]){
  for(const mutate of [r=>r.roles=['active','active'],r=>r.sync='unknown',r=>r.backend='X',
   r=>r.connection=id(0),r=>r.sequence++,r=>r.extra=true,r=>r.sent+=101,r=>r.received+=401]){
   const {context,sessions,fresh}=trial();
   mutate(fresh.samples[i]);
   assert.equal(assessPair(context,sessions,signed(fresh,peer)).status,'HOLD');
  }
 }
});
test('hold on mismatched signatures, sessions, scope, age and duplicate requests',()=>{
 for(const mutate of [
  t=>t.context.tls=undefined,t=>t.context.runId=id(1),t=>t.context.now+=30000,
  t=>t.context.peerKey=observer.publicKey,t=>t.fresh.samples.pop(),
  t=>t.fresh.samples[22].connection=t.fresh.samples[2].connection,
  t=>t.fresh.at=t.data.at-1,t=>t.fresh.at=t.context.now+1,
  t=>{t.data.streams[1][12].received++;t.sessions=signed(t.data)},
  t=>{t.data.streams[0][0].event='RESET';t.sessions=signed(t.data)},
  t=>t.sessions.signature='0'.repeat(128),t=>t.fresh.error=true
 ]){
  const t=trial(true);
  mutate(t);
  assert.equal(assessPair(t.context,t.sessions,signed(t.fresh,peer)).status,'HOLD');
 }
 const {context,sessions,fresh}=trial();
 assert.equal(assessPair(context,sessions,signed(fresh)).status,'HOLD');
 context.peerKey=observer.publicKey;
 assert.equal(assessPair(context,sessions,signed(fresh)).status,'HOLD');
});
