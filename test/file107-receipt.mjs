// Offline admission for two fixed attended file merges on disposable copies.
// The caller authenticates the private journal, closure, inventory captures
// and supervisor revision. No row authorizes a write or proves traffic,
// packaged delivery, or restoration of the original VM disks.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {fileTarget107} from './module106-grant.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const commit=s=>typeof s==='string'&&/^[0-9a-f]{40}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('FILE_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const names=(value,list)=>same(Reflect.ownKeys(value).sort(),list.split(' ').sort());
const pins={
 rule:{
  proposal:'4e2bc396dfc90045ed86dffa79e730b07dd5d401e735c05bb47b8d284bcaea24',
  inverse:'b06726456e5fa9d45691b23fd5efd83bb0cc37a7c4863cc0f38122fcbb5bc6e8'
 },
 template:{
  proposal:'e02de29b6dd04d07b3aa7fa380fe8a18bd50667693e347744a86488d4fa14fd7',
  inverse:'5e584cc4d71652c74ebc4bdb8c0f7ba0fe0ddd001de27206120d24f24d27e001'
 }
};

function expected(slot,family,missingDelete){
 check([1,2].includes(slot)&&typeof family==='string'&&Object.hasOwn(pins,family));
 check(typeof missingDelete==='string'&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(missingDelete));
 const scope=detachedLifecycleScope(family);
 return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:slot===1?'asm,ltm':'apm,ltm',disposableCopy:true,...pins[family],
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
export function verifyFileReceipt(grantBytes,side,family,files,proof){
 try{
  check(arguments.length===5&&['1','2'].includes(side)&&typeof family==='string'&&Object.hasOwn(pins,family));
  const slot=Number(side),step=family+'-lifecycle',key=step+side;
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(names(proof,'source closure before after'));
  const {source,closure,before,after}=proof;
  check(commit(source)&&Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  const result=expected(slot,family,decode(files[key+'-result']).value.missingDelete);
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
  const ref=fileTarget107(grant,side,step,result.scope);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {source,slot,disposableCopy:true,grant:id,trial:grant.code,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}

// One public record may cover either or both families. Each included
// family must have independent, non-overlapping receipts on both slots.
export function matchesFileReceipts(record){
 try{
  const {trials}=record;
  check(arguments.length===1&&same(record,{version:'1.07',trials})&&
   Array.isArray(trials)&&[2,4].includes(trials.length));
  let previous=0;
  const seen=new Map(),grants=new Set(),codes=new Set();
  for(const row of trials){
   const {source,slot,grant,trial,started,guards,finished,result}=row;
   chronology(started,guards,finished);
   check(commit(source)&&digest(grant)&&digest(trial)&&started>previous&&!grants.has(grant));
   const {family,missingDelete}=result;
   check(same(row,{source,slot,disposableCopy:true,grant,trial,started,guards,finished,
    grantClosed:true,managementRestored:true,baselineMatched:true,result:expected(slot,family,missingDelete)}));
   const mask=seen.get(family)??0;
   check(!(mask&slot));
   seen.set(family,mask|slot);
   grants.add(grant);
   codes.add(trial);
   previous=finished;
  }
  return [...seen.values()].every(mask=>mask===3)&&[...codes].every(code=>!grants.has(code));
 }catch{return false}
}
