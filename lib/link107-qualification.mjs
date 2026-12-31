// One merge file owns both detached GTM objects. The inverse must remove
// the link first and the datacenter second in one validated transaction.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {link107,routingProfile} from './link107-inventory.mjs';

// detachedLifecycleScope('link') binds the lab scripts and both fixed
// declarations. A matching pair on another trial revision is insufficient.
export const linkTrialScope='6a0a498f9c66b25a1d2101eb98491f6207c9958b58fabc66b2ff8e3b70cf9554';
const pin='af25f1f1bcf6174187d1c098d37784987dc8e287f087accfab52583acce2a367';
export const linkMissing='REJECTED 01020036:3';
export const datacenterMissing='REJECTED 01020036:3';
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const hash=s=>createHash('sha256').update(s).digest('hex');
const check=ok=>{if(!ok)throw Error('FILE107_UNQUALIFIED')};

export function qualifiedLink(merge,undo){
 check(arguments.length===2&&merge===link107.create&&undo===link107.remove&&digest(pin)&&
  [linkMissing,datacenterMissing].every(code=>/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(code)));
 const raw=readFileSync(new URL('../evidence/link-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(raw)===pin);
 const record=JSON.parse(raw),{trials}=record;
 check(same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2);
 const scope=linkTrialScope;
 check(digest(scope)&&trials[0].grant!==trials[1].grant);
 let previous=0;
 const slots=new Set([1,2]);
 for(const t of trials){
  const {slot,source,grant,trial,started,guards,finished}=t;
  check(slots.delete(slot)&&typeof source==='string'&&/^[a-f0-9]{40}$/.test(source)&&digest(grant)&&digest(trial)&&
   trials.every(row=>row.grant!==trial)&&Array.isArray(guards)&&guards.length===4);
  const times=[previous,started,...guards,finished];
  check(times.every((stamp,j)=>Number.isSafeInteger(stamp)&&(!j||stamp>times[j-1]))&&
   finished-guards[3]>=3000&&finished-started<2700000);
  previous=finished;
  check(same(t,{source,slot,disposableCopy:true,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result:{
    result:'OBSERVED',status:'RESTORED',family:'link',scope,version:'17.5.1.6',build:'0.0.25',
    modules:routingProfile,disposableCopy:true,proposal:hash(merge),inverse:hash(undo),
    events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
    missingDelete:linkMissing,missingDatacenter:datacenterMissing,combined:'MERGE_ONLY',postStateInverse:'CLEAN',
    cleanup:true,trafficVerified:false,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}
