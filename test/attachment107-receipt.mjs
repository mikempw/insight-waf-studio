// Offline admission of a fixed listener attachment on two disposable copies.
// The caller authenticates the grant, journal, closure and independent copy
// captures. No guest, target credentials or execution authorization here.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {attachmentTarget} from './attachment107-grant.mjs';
import {attachmentFixture} from './attachment107-lifecycle.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const commit=s=>typeof s==='string'&&/^[0-9a-f]{40}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('ATTACHMENT_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const names=(value,list)=>same(Reflect.ownKeys(value).sort(),list.split(' ').sort());
const step='attachment-lifecycle';
const numbered=name=>Array.from({length:8},(_,i)=>name+i);
const actions=['RULE',...numbered('SETUP'),'HTTP BEFORE','ATTACH','HTTP ATTACHED','DETACH',
 'HTTP DETACHED',...numbered('CLEANUP'),'REMOVE'];
const permits=['BEGIN',...actions.flatMap(a=>a.startsWith('HTTP ')?[a,'CONFIRMED '+a]:[a]),'RESTORED'];

function expected(slot){
 return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:['asm,ltm','apm,ltm'][slot-1],
  scope:attachmentFixture(),forward:'0351b72806bce93c94f48c5353029fc22a6b1ee13d572f2f2999da92d1e3c0ad',
  inverse:'57e29754d7ebcd9a192c8f8e1e74813d66bbfa6e30b3ad3ee4384c4148de44d5',
  rule:'4e2bc396dfc90045ed86dffa79e730b07dd5d401e735c05bb47b8d284bcaea24',
  events:[...actions],samples:Array(3).fill('A'.repeat(16)),postStateInverse:'CLEAN',ruleRetained:true,
  cleanup:true,disposableCopy:true,productionApproved:false,deploymentEnabled:false};
}
function decode(bytes){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=16384);
 const parsed=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(parsed))));
 return parsed;
}
function chronology(started,guards,finished){
 check(Array.isArray(guards)&&guards.length===28&&permits.length===28);
 const stamps=[started,...guards,finished];
 // After the guest confirms RESTORED, isolatedModule waits at least three
 // seconds after bridge release before confirming the final inventory.
 check(stamps.every((n,i)=>time(n)&&(!i||n>stamps[i-1]))&&
  finished-guards.at(-1)>=3000&&finished-started<2700000);
}

// Require exact compact bytes, including the frame order written by the
// supervisor. Files are keyed between trial-<grant digest>- and .json.
export function verifyAttachmentReceipt(grantBytes,side,files,proof){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  const slot=Number(side),key=step+side;
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(names(proof,'source closure before after'));
  const {source,closure,before,after}=proof;
  check(commit(source)&&Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  const result=expected(slot);
  const frames=[
   [key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...permits.map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:result.scope}]),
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
  const ref=attachmentTarget(grant,side,step,result.scope);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {source,slot,disposableCopy:true,grant:id,trial:grant.code,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}

// The public record contains no raw target identities, addresses or commands.
export function matchesAttachmentReceipts(record){
 try{
  const {trials}=record;
  check(arguments.length===1&&same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2);
  let previous=0;
  const slots=new Set([1,2]),grants=new Set();
  for(const row of trials){
   const {source,slot,grant,trial,started,guards,finished}=row;
   chronology(started,guards,finished);
   check(slots.delete(slot)&&commit(source)&&digest(grant)&&digest(trial)&&started>previous&&!grants.has(grant));
   check(same(row,{source,slot,disposableCopy:true,grant,trial,started,guards,finished,
    grantClosed:true,managementRestored:true,baselineMatched:true,result:expected(slot)}));
   grants.add(grant);
   previous=finished;
  }
  return trials.every(row=>!grants.has(row.trial));
 }catch{return false}
}
