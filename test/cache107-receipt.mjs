// Offline structural verification only. The caller owns the provenance
// of the supplied bytes and the independent source and trial pins. These
// are attended controller observations, never operator authorization or a
// DNS service, packaged platform, or original-disk restoration verdict.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {cacheLifecycleScope} from './cache107-lifecycle.mjs';
import {combinedTarget} from './module106-grant.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('CACHE_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const pins={
 cache:'cdcc375f2b845ea848ee4710395f990e60de1bcdd058ee757c46a91e0ce8c1e2',
 resolver:'46831534b28d3e3c6299f28dff1a17a533570f3b9dcb67db5a380c0182ce08b3'
};

function expected(family){
 check(family==='cache'||family==='resolver');
 const key=family==='cache'?'ltm dns cache transparent /Common/studio_cache':'ltm dns cache resolver /Common/studio_resolver';
 const scope=cacheLifecycleScope(family);
 check(scope===pins[family]);
 return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:'apm,asm,ltm',disposableCopy:true,proposal:hash('create '+key+' description Regional'),
  inverse:hash('delete '+key),events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  combined:'REJECTED 01020036:3',postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
}
export function matchesCacheResult(family,result){
 try{return arguments.length===2&&same(result,expected(family))}catch{return false}
}

function decode(bytes,limit){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=limit);
 const value=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(value))));
 return value;
}

// The attended writer hashes compact JSON.stringify(grant) and writes
// compact {at,value} buffers without trailing newlines. Supply six raw
// record buffers keyed by the part between trial-<grant>- and .json.
export function verifyCacheReceipt(grantBytes,side,family,files){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  const result=expected(family),step=family+'-lifecycle',key=step+side;
  const grant=decode(grantBytes,65536),id=hash(grantBytes);
  const rows=[
   [key+'-intent',{step,side,fixture:grant.wizardFixture,disposableCopy:true}],
   ...[1,2,3,4].map(i=>[key+'-guard-'+i,{family,fixture:result.scope}]),
   [key+'-result',result]
  ];
  check(files&&same(Object.keys(files).sort(),rows.map(([name])=>name).sort()));
  const journal=rows.map(([name,value])=>{
   const raw=files[name],entry=decode(raw,16384);
   check(time(entry.at)&&raw.equals(Buffer.from(JSON.stringify({at:entry.at,value}))));
   return entry;
  });
  const times=journal.map(entry=>entry.at);
  const started=times[0],finished=times.at(-1);
  check(times.every((at,i)=>!i||at>times[i-1])&&time(grant.issued)&&grant.expires>started+660000&&
   finished<grant.expires&&id!==grant.code);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  combinedTarget(grant,side,step,result.scope);
  return {slot:Number(side),disposableCopy:true,grant:id,trial:grant.code,started,finished,
   managementRestored:true,baselineMatched:true,result:journal.at(-1).value};
 }catch{return fail()}
}

// The journal emits a result only after the isolated and released guest
// snapshots match. Never accept an intent or guard as a completed trial.
export function matchesCacheReceipts(record){
 try{
  const {source,trial,trials}=record;
  if(arguments.length!==1||typeof source!=='string'||!/^[0-9a-f]{40}$/.test(source)||!digest(trial)||
   !Array.isArray(trials)||trials.length!==4||!same(record,{version:'1.07',source,trial,trials}))return false;
  const seen=new Set(),grants=new Set([trial]);
  let previous=0;
  for(const row of trials){
   const {slot,grant,started,finished,result}=row;
   if(![1,2].includes(slot)||!digest(grant)||grants.has(grant)||!time(started)||!time(finished)||
    started<=previous||finished<=started||finished-started>=2700000||
    !same(row,{slot,disposableCopy:true,grant,trial,started,finished,managementRestored:true,baselineMatched:true,result})||
    !matchesCacheResult(result.family,result))return false;
   const key=slot+'/'+result.family;
   if(seen.has(key))return false;
   seen.add(key);
   grants.add(grant);
   previous=finished;
  }
  return seen.size===4;
 }catch{return false}
}
