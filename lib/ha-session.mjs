// Local diagnosis only. The observer signs one ordered stream in a domain
// distinct from approval, fleet snapshots and historical HTTP probe results.
import {verify,KeyObject} from 'node:crypto';
import {isIP} from 'node:net';
import {fleetScope} from './fleet-rehearsal.mjs';

export const phases=Object.freeze(['BEFORE','LOSS','REJOIN','RESTORED']);
export const counts=Object.freeze([16,32,16,16]);
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
function check(ok){if(!ok)throw Error('Invalid established-session observation')}
function exact(row,keys){
 check(row&&Object.getPrototypeOf(row)===Object.prototype&&Object.keys(row).length===keys.length&&
  keys.every(key=>Object.hasOwn(row,key)));
}

// All context values come from the trusted controller. The five boundaries
// delimit four observed intervals on the same clock, including loss and rejoin.
export function sessionScope({plan,runId,connections,boundaries,tls}){
 check(plan.strategy==='ha'&&digest(runId));
 check(Array.isArray(connections)&&connections.length>0&&connections.length<=16&&
  new Set(connections).size===connections.length&&[...connections].every(digest));
 check(Array.isArray(boundaries)&&boundaries.length===5);
 for(const [i,t] of boundaries.entries())check(time(t)&&(!i||t>boundaries[i-1]));
 check(boundaries[4]-boundaries[0]<=60000);
 const args=[fleetScope(plan),runId,[...connections],[...boundaries]];
 if(tls===undefined)return ['studio/rc61/established-sessions',...args];
 exact(tls,['servername','certificateSha256']);
 const {servername,certificateSha256}=tls;
 check(digest(certificateSha256)&&typeof servername==='string'&&servername.length<=253&&
  !isIP(servername)&&servername.includes('.')&&servername.split('.').every(label=>
   /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)));
 return ['studio/rc71/established-tls-sessions',...args,servername,certificateSha256];
}

export function assessSessions(context,envelope){
 const limits={deploymentEnabled:false,reentryAuthorized:false};
 try{
  const scope=sessionScope(context);
  const {observerKey,now}=context;
  const connections=scope[3],boundaries=scope[4];
  check(observerKey instanceof KeyObject&&observerKey.type==='public'&&observerKey.asymmetricKeyType==='ed25519');
  check(time(now)&&now>=boundaries[4]&&now-boundaries[4]<30000);
  exact(envelope,['payload','signature']);
  const {payload,signature}=envelope;
  check(typeof payload==='string'&&payload.length<262144&&typeof signature==='string'&&
   /^[a-f0-9]{128}$/.test(signature)&&verify(null,Buffer.from(payload),observerKey,Buffer.from(signature,'hex')));
  const data=JSON.parse(payload);
  exact(data,['scope','at','streams']);
  check(JSON.stringify(data)===payload&&JSON.stringify(data.scope)===JSON.stringify(scope));
  check(time(data.at)&&data.at>=boundaries[4]&&data.at<=now);
  check(Array.isArray(data.streams)&&data.streams.length===connections.length);
  const blockers=new Set();
  for(const [i,stream] of data.streams.entries()){
   check(Array.isArray(stream)&&stream.length===80);
   let previous,ack,index=0;
   for(const [p,phase] of phases.entries()){
    const start=boundaries[p],end=boundaries[p+1];
    for(let n=0;n<counts[p];n++,index++){
     const row=stream[index];
     exact(row,['phase','sequence','connection','sent','received','event']);
     check(row.phase===phase&&row.sequence===index+1&&digest(row.connection));
     check(time(row.sent)&&row.sent>=start&&row.sent<end);
     if(n===0)check(row.sent-start<=600);
     if(previous!==undefined)check(row.sent>previous&&row.sent-previous<=600&&row.sent>=ack);
     if(row.connection!==connections[i])blockers.add('connection_changed');
     check(['ACK','TIMEOUT','RESET','RECONNECT','CLOSED'].includes(row.event));
     if(row.event==='ACK'){
      check(time(row.received)&&row.received>=row.sent&&row.received<end);
      if(row.received-row.sent>400)blockers.add('late_response');
      ack=row.received;
     }else{
      check(row.received===null);
      blockers.add(row.event.toLowerCase());
      ack=row.sent;
     }
     previous=row.sent;
    }
    check(end-previous<=600);
   }
  }
  return {...limits,status:blockers.size?'HOLD':'CONSISTENT',connections:connections.length,
   observations:connections.length*80,blockers:[...blockers]};
 }catch{
  return {...limits,status:'HOLD',blockers:['invalid_or_missing_session_evidence']};
 }
}
