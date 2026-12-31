// Row 29. Reduce private evidence from an attended DNS listener trial.
// The owner verifies journal authenticity and the source revision outside
// this offline parser. Synthetic inputs cannot certify an appliance.
// No credential, network, inventory, boot or checkpoint detail is exported.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {routingTarget} from './module106-grant.mjs';
import {udpLifecycleFixture,udpGuards} from './udp107-lifecycle.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const commit=s=>typeof s==='string'&&/^[0-9a-f]{40}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('UDP_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const names=(value,list)=>same(Reflect.ownKeys(value).sort(),list.split(' ').sort());
// Qualify only the single UDP command. Track both fixture hashes separately.
const proposal='cd2053464ce88f26f779b162f9f3e28272c874b426ed01258fa00cd7740bf100';
const inverse='f79ab3322c073520c854a2b1e48fd0a08c759ee2d9ca8bd00a7d5d583297f802';
const fixtureProposal='4005dae46eaba108a7e04d7b042d09574736dd89f8ebe8829fd799f5728c8586';
const fixtureInverse='82fd75928879cd2b174c815d25ff11a18e2f047626c3265f5ba6cd8711b145f0';
const actions=['BEGIN','VLAN','CREATE','DELETE','UNVLAN','RESTORED'];

function expected({missingDnsProfile}){
 check(same(udpGuards,actions));
 check(typeof missingDnsProfile==='string'&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(missingDnsProfile));
 const scope=udpLifecycleFixture();
 return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:'gtm,ltm',
  family:'udp',scope,proposal,inverse,fixtureProposal,fixtureInverse,missingDnsProfile,
  events:['READY VLAN','BASELINE','READY CREATE','READBACK','INVERSE_VALIDATED',
   'READY DELETE','BASELINE_RESTORED','READY UNVLAN','RESTORED'],
  postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,
  trafficVerified:false,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
}
function decode(bytes){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=16384);
 const parsed=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(parsed))));
 return parsed;
}
function chronology(started,guards,finished){
 check(Array.isArray(guards)&&guards.length===actions.length);
 const stamps=[started,...guards,finished];
 // isolatedModule() requires a three-second settling interval after the
 // guard channel closes, then a fresh snapshot after management release.
 check(stamps.every((n,i)=>time(n)&&(!i||n>stamps[i-1]))&&
  finished-guards.at(-1)>=3000&&finished-started<2700000);
 // Baseline, fixture settle, retained readback, GTM recovery and removal.
 check([15000,7000,2000,15000,20000].every((ms,i)=>guards[i+1]-guards[i]>=ms));
}

// Supply separate Buffer reads of the compact grant and its retired
// workflow94.<issued>.closed file. The eight compact JSON journal buffers
// are keyed between trial-<grant digest>- and .json. before and after are
// independent copy references from the paired controller inventory.
export function verifyUdpReceipt(grantBytes,side,family,files,proof){
 try{
  check(arguments.length===5&&['1','2'].includes(side)&&family==='udp');
  const slot=Number(side),step=family+'-lifecycle',key=step+side;
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(names(proof,'source closure before after'));
  const {source,closure,before,after}=proof;
  check(commit(source)&&Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  const result=expected(decode(files[key+'-result']).value);
  const frames=[
   [key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...actions.map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:result.scope}]),
   [key+'-result',result]
  ];
  check(names(files,frames.map(([name])=>name).join(' ')));
  const times=frames.map(([name,value])=>{
   const raw=files[name],{at}=decode(raw);
   check(raw.equals(Buffer.from(JSON.stringify({at,value}))));
   return at;
  });
  const started=times[0],guards=times.slice(1,-1),finished=times.at(-1);
  chronology(started,guards,finished);
  check(id!==grant.code&&time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
  const {inventory,journalDigest,pair}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(pair)&&pair.length===2&&pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   pair[0][1]!==pair[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=routingTarget(grant,side,step,result.scope);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {source,slot,disposableCopy:true,grant:id,trial:grant.code,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}

// A paired report needs one distinct, non-overlapping trial per slot.
// The caller keeps the private receipts and verifies the source revision.
export function matchesUdpReceipts(record){
 try{
  const {trials}=record;
  check(arguments.length===1&&same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2);
  let previous=0;
  const slots=new Set([1,2]),grants=new Set();
  for(const row of trials){
   const {source,slot,grant,trial,started,guards,finished,result}=row;
   chronology(started,guards,finished);
   check(slots.delete(slot)&&commit(source)&&digest(grant)&&digest(trial)&&started>previous&&!grants.has(grant));
   check(same(row,{source,slot,disposableCopy:true,grant,trial,started,guards,finished,
    grantClosed:true,managementRestored:true,baselineMatched:true,result:expected(result)}));
   grants.add(grant);
   previous=finished;
  }
  return trials.every(row=>!grants.has(row.trial))&&same(trials[0].result,trials[1].result);
 }catch{return false}
}
