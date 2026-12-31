// Offline admission of attended, detached FPS profile copy trials.
// A changed provisioned copy can differ from its original saved configuration.
// Its own pre- and post-lifecycle captures must match the grant reference.
// The caller authenticates the private journal, closure, inventory captures
// and supervisor revision. No row authorizes a write or proves traffic,
// packaged delivery, or restoration of the original VM disks.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {fraudTarget} from './module106-grant.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const commit=s=>typeof s==='string'&&/^[0-9a-f]{40}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('FPS_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const names=(value,list)=>same(Reflect.ownKeys(value).sort(),list.split(' ').sort());
const proposal='c28b083a5e01a5dd647d7aeac7277c5db744139211e4187042e705e67556771a';
const inverse='8fde6ed9598800dbc714b9879cf033aa507f898d60f8d6ae5b4228c612427520';

function expected(missingDelete,slot){
 check(typeof missingDelete==='string'&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(missingDelete));
 const scope=detachedLifecycleScope('fps','F5BIGIP'+slot);
 return {result:'OBSERVED',status:'RESTORED',family:'fps',scope,version:'17.5.1.6',build:'0.0.25',
  modules:'fps,ltm',disposableCopy:true,proposal,inverse,
  events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  missingDelete,combined:'MERGE_ONLY',postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
}
function decode(bytes){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=16384);
 const parsed=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(parsed))));
 return parsed;
}
function chronology(started,guards,finished){
 check(Array.isArray(guards)&&guards.length===4);
 const stamps=[started,...guards,finished];
 // isolatedModule() requires a three-second settling interval after the
 // guard channel closes, then a fresh snapshot after management release.
 check(stamps.every((n,i)=>time(n)&&(!i||n>stamps[i-1]))&&
  finished-guards[3]>=3000&&finished-started<2700000);
}

// Supply separate Buffer reads of the compact grant and its retired
// workflow94.<issued>.closed file. The six compact JSON journal buffers
// are keyed between trial-<grant digest>- and .json. before and after are
// independent copy references from the paired controller inventory.
export function verifyFpsReceipt(grantBytes,side,family,files,proof){
 try{
  check(arguments.length===5&&['1','2'].includes(side)&&family==='fps');
  const slot=Number(side),step=family+'-lifecycle',key=step+side;
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(names(proof,'source closure before after'));
  const {source,closure,before,after}=proof;
  check(commit(source)&&Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  const result=expected(decode(files[key+'-result']).value.missingDelete,slot);
  const frames=[
   [key+'-intent',{step,side,fixture:grant.wizardFixture,disposableCopy:true}],
   ...[1,2,3,4].map(i=>[key+'-guard-'+i,{family,fixture:result.scope}]),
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
  check(id!==grant.code&&time(grant.issued)&&grant.expires>started+660000&&finished<grant.expires);
  const {inventory,journalDigest,pair}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(pair)&&pair.length===2&&pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   pair[0][1]!==pair[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=fraudTarget(grant,side,step,result.scope);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {source,slot,disposableCopy:true,grant:id,trial:grant.code,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}

// A paired report needs one distinct, non-overlapping trial per slot.
// The caller keeps the private receipts and verifies the source revision.
export function matchesFpsReceipts(record){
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
    grantClosed:true,managementRestored:true,baselineMatched:true,result:expected(result.missingDelete,slot)}));
   grants.add(grant);
   previous=finished;
  }
  return trials.every(row=>!grants.has(row.trial));
 }catch{return false}
}
