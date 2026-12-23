// Controller-side diagnostic. Only the installed broker may perform a signed
// preflight. Never use browser-supplied bindings or initiate an approval here.
import {isDeepStrictEqual} from 'node:util';
import {compareCandidate,installedBroker} from './disposition-broker.mjs';
import {exactFields} from './incident-review.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed management access')};
const hold=(reason,preflightBound=false)=>Object.freeze({status:'HOLD',reason,preflightBound,
 exclusiveWriterProven:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});

// readOriginal is original() from rc88-admission. The broker authenticates
// nonce-bound replies and rechecks installed policy before and after exchange.
export function assessManagementAccess(readOriginal,openBroker=installedBroker,clock=Date.now){
 let reason='ORIGINAL_PAIR_UNCONFIRMED';
 try{
  const start=clock(),before=structuredClone(readOriginal());
  const {summary,binding,ids,path}=before;
  check(Number.isSafeInteger(start)&&start>0&&Number.isSafeInteger(summary.watermark)&&
   summary.watermark>=0&&summary.watermark<=start&&summary.quarantined===2&&
   [0,1].includes(summary.dispositions)&&typeof path==='string'&&path.length>0&&
   Array.isArray(ids)&&ids.length===3&&ids.every(id=>Array.isArray(id)&&id.length===5&&
    id.every(n=>typeof n==='bigint'))&&exactFields(binding,['inventory','journalDigest','pair']));
  if(summary.controllerHolds!==0)return hold('CONTROLLER_HELD');
  reason='INSTALLED_AUTHORITY_UNCONFIRMED';
  const channel=openBroker();
  check(channel.installed===true);
  const bytes=Buffer.from(JSON.stringify(channel.policy));
  compareCandidate(bytes,binding);
  reason='PREFLIGHT_UNCONFIRMED';
  const fresh=previous=>{
   const now=clock();
   check(Number.isSafeInteger(now)&&now>=previous&&now-start<10000);
   return now;
  };
  const sent=fresh(start);
  check(channel.exchange('preflight',structuredClone(binding))==='BOUND');
  const received=fresh(sent);
  check(JSON.stringify(channel.policy)===bytes.toString());
  reason='CONTROLLER_CHANGED_OR_STALE';
  check(isDeepStrictEqual(before,structuredClone(readOriginal())));
  fresh(received);
  // Preflight checks the coordinator binding, even without an active
  // exclusive lease. A check request is valid only inside a pending grant.
  return hold('BOUND_ONLY_EXTERNAL_EXCLUSION_REQUIRED',true);
 }catch{return hold(reason)}
}
