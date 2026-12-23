// Read-only correlation of two independent observations of a fixed HA trial.
import {createHash,KeyObject,verify} from 'node:crypto';
import {assessSessions,sessionScope,phases} from './ha-session.mjs';

const check=ok=>{if(!ok)throw Error('Invalid paired HA observation')};
function exact(value,keys){
 check(value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k)&&
   Object.getOwnPropertyDescriptor(value,k).enumerable&&Object.hasOwn(Object.getOwnPropertyDescriptor(value,k),'value')));
}
const hash=s=>createHash('sha256').update(s).digest('hex');

export function pairedScope(context,sessions){
 exact(sessions,['payload','signature']);
 check(assessSessions(context,sessions).status==='CONSISTENT');
 check(context.plan.units[0].probeCount===32);
 return ['studio/rc71/ha-paired',sessionScope(context),hash(sessions.payload),sessions.signature];
}

export function assessPair(context,sessions,observation){
 const limits={deploymentEnabled:false,reentryAuthorized:false,productionQualified:false};
 try{
  const scope=pairedScope(context,sessions);
  const {observerKey,peerKey,now}=context;
  check(peerKey instanceof KeyObject&&peerKey.type==='public'&&peerKey.asymmetricKeyType==='ed25519'&&
   !peerKey.equals(observerKey));
  exact(observation,['payload','signature']);
  const {payload,signature}=observation;
  check(typeof payload==='string'&&payload.length<=65536&&typeof signature==='string'&&
   /^[a-f0-9]{128}$/.test(signature)&&verify(null,Buffer.from(payload),peerKey,Buffer.from(signature,'hex')));
  const data=JSON.parse(payload);
  exact(data,['scope','at','samples']);
  check(JSON.stringify(data)===payload&&JSON.stringify(data.scope)===JSON.stringify(scope));
  const session=JSON.parse(sessions.payload);
  check(Number.isSafeInteger(data.at)&&data.at>=session.at&&data.at<=now);
  check(Array.isArray(data.samples)&&data.samples.length===80);
  const blockers=new Set(),seen=new Set();
  let last=0;
  for(const [i,r] of data.samples.entries()){
   exact(r,['phase','sequence','sent','received','connection','backend','roles','sync']);
   const phase=session.streams[0][i].phase;
   const p=phases.indexOf(phase),start=context.boundaries[p],end=context.boundaries[p+1];
   check(r.phase===phase&&r.sequence===i+1&&Number.isSafeInteger(r.sent)&&
    Number.isSafeInteger(r.received)&&r.sent>=last&&r.received>=r.sent&&r.received<end&&
    r.sent>=start);
   if((phase!==data.samples[i-1]?.phase&&r.sent-start>600)||
      (phase!==data.samples[i+1]?.phase&&end-r.sent>600))blockers.add('phase_gap');
   check(typeof r.connection==='string'&&/^[a-f0-9]{64}$/.test(r.connection));
   if(seen.has(r.connection)||context.connections.includes(r.connection))blockers.add('reused_connection');
   seen.add(r.connection);
   if(session.streams.some(stream=>Math.abs(stream[i].sent-r.sent)>100))blockers.add('sampling_skew');
   if(i&&(r.sent<=data.samples[i-1].sent||r.sent-data.samples[i-1].sent>600))blockers.add('gap');
   if(r.received-r.sent>400)blockers.add('late_response');
   if(r.backend!==(phase==='RESTORED'?'A':'B'))blockers.add('request_failed_or_misrouted');
   const roles=phase==='BEFORE'?['active','standby']:phase==='LOSS'?['fenced','active']:['standby','active'];
   if(JSON.stringify(r.roles)!==JSON.stringify(roles))blockers.add('unexpected_roles');
   if(r.sync!==(phase==='LOSS'?'isolated':'in-sync'))blockers.add('unexpected_sync');
   last=r.received;
  }
  return {...limits,status:blockers.size?'HOLD':'CONSISTENT',blockers:[...blockers],
   freshRequests:80,establishedExchanges:session.streams.length*80};
 }catch{
  return {...limits,status:'HOLD',blockers:['invalid_or_missing_pair']};
 }
}
