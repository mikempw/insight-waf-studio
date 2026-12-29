// Offline structural verification only. The caller owns the provenance
// of the supplied bytes and the independent source and trial pins. These
// are attended controller observations, never operator authorization or a
// traffic, packaged platform, or original-disk restoration verdict.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {combinedTarget} from './module106-grant.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('DETACHED_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
// Scope hashes belong to the recorded supervisor. Never infer a historical
// command or inventory shape from a later revision of the runner.
const fixtures={
 app:{
  scope:'378c907aa94f4cd7cd132a5f712870182e5c2e4febe0cfb6ef107ee2f8ebf26a',
  create:'create sys application service /Common/qa_app template none',
  remove:'delete sys application service /Common/qa_app.app/qa_app',
  combined:'REJECTED 01020036:3'
 },
 dos:{
  scope:'6f2389607f038a0b4dfd19e9decd77a1bbd1b498fa119e12d9d48f67770b66aa',
  create:'create security dos profile /Common/qa_dos description qa',
  remove:'delete security dos profile /Common/qa_dos',
  combined:'REJECTED 01070295:3'
 },
 linked:{
  scope:'05a98cabd0b7a2e40370160344bb12b2868df962ea8584ce6f4b7b5936813c75',
  create:'create apm policy access-policy /Common/qa_access type access-policy\n'+
   'create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }',
  remove:'delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access',
  combined:'REJECTED 01070295:3'
 }
};
function expected(family,missingDelete){
 check(typeof family==='string'&&Object.hasOwn(fixtures,family));
 check(typeof missingDelete==='string'&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(missingDelete));
 const {scope,create,remove,combined}=fixtures[family];
 return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:'apm,asm,ltm',disposableCopy:true,proposal:hash(create),inverse:hash(remove),
  events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  missingDelete,combined,postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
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
export function verifyDetachedReceipt(grantBytes,side,family,files){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  check(typeof family==='string'&&Object.hasOwn(fixtures,family));
  const step=family+'-lifecycle',key=step+side;
  const result=expected(family,decode(files[key+'-result'],16384).value.missingDelete);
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

// Each family in the report must have its own successful observation
// from each slot. Supervisors may differ. A public row never carries
// a grant, inventory or controller identity in cleartext.
export function matchesDetachedReceipts(record){
 try{
  const {trials}=record;
  if(arguments.length!==1||!Array.isArray(trials)||![2,4,6].includes(trials.length)||
   !same(record,{version:'1.07',trials}))return false;
  const families=new Map(),grants=new Set(),codes=new Set();
  let previous=0;
  for(const row of trials){
   const {source,slot,grant,trial,started,finished,result}=row;
   if(typeof source!=='string'||!/^[0-9a-f]{40}$/.test(source)||!digest(trial)||!digest(grant)||
    ![1,2].includes(slot)||grants.has(grant)||!time(started)||!time(finished)||
    started<=previous||finished<=started||finished-started>=2700000||
    !same(row,{source,slot,disposableCopy:true,grant,trial,started,finished,
     managementRestored:true,baselineMatched:true,result})||
    !same(result,expected(result.family,result.missingDelete)))return false;
   const mask=families.get(result.family)??0;
   if(mask&slot)return false;
   families.set(result.family,mask|slot);
   grants.add(grant);
   codes.add(trial);
   previous=finished;
  }
  return [...families.values()].every(mask=>mask===3)&&[...codes].every(id=>!grants.has(id));
 }catch{return false}
}
