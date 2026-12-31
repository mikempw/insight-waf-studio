// One exact detached per-request reject policy on two APM/LTM copies.
// Scope binds all four declarations, six generated customization objects,
// byte-exact stripped root and saved checks, and post-state inverse.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {request107} from './request107-inventory.mjs';

export const requestTrialScope='f69a5021ed5862e91dc36fc89d1984e665350e26783e144b163253caa6cd21ea';
const pin='cc6c73c81b90b30ae005d9b33c79f52e1b28db6d1612e99525621dcc3c9a37b1';
export const requestMissing=Object.freeze([
 'REJECTED 01020036:3','REJECTED 01020036:3','REJECTED 01020036:3','REJECTED 01020036:3'
]);
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const hash=s=>createHash('sha256').update(s).digest('hex');
const check=ok=>{if(!ok)throw Error('FILE107_UNQUALIFIED')};

export function qualifiedRequest(merge,undo){
 check(arguments.length===2&&merge===request107.create&&undo===request107.remove&&digest(pin)&&
  requestMissing.every(code=>/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(code)));
 const raw=readFileSync(new URL('../evidence/request-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(raw)===pin);
 const record=JSON.parse(raw),{trials}=record;
 check(same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2);
 const scope=requestTrialScope;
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
    result:'OBSERVED',status:'RESTORED',family:'request',scope,version:'17.5.1.6',build:'0.0.25',
    modules:'apm,ltm',disposableCopy:true,proposal:hash(merge),inverse:hash(undo),
    events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
    missingDelete:requestMissing[0],missingObjects:requestMissing,missingAgent:'REJECTED 01020036:3',
    sessionVerified:false,attached:false,combined:'MERGE_ONLY',postStateInverse:'CLEAN',
    cleanup:true,trafficVerified:false,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}
