// Private, offline workflow94 journal reduction for the second ASM/LTM copy.
// The caller authenticates journal origin, captures, supervisor and the
// independently read workflow94.<issued>.closed file. A structurally valid
// candidate is NOT publication evidence. Archived admission also requires
// a separately checked, source-pinned report for each appliance.
// No traffic, policy content, original-disk or deployment authorization.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {wafPolicyFixture,wafPolicyTarget} from './waf107-policy.mjs';
import {wafBindFixture,wafBindTarget} from './waf107-bind.mjs';
import {splitWaf107} from './waf107-split.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('WAF_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const names=(value,list)=>Object.getPrototypeOf(value)===Object.prototype&&
 same(Reflect.ownKeys(value).sort(),list.split(' ').sort());
// trialCode hashes the delivered bytes, including script line endings.
// Pinned against a Linux Git archive plus the qualified native executable.
const source='3c4a595d5d992acaf607283f3632cdab238eec48';
const trial='6b44b28a156bf088f8e6f22c0ab6171347af0d80363fc80b38b204792db4d12d';
const pins={
 direct:['6ad30049ddc64b0f5b00d6df93f79c82cd5e2ee5ecda33cd73af4a65fc1fcd8c','7545d021761460027ec1c3aed1480c5b0d7c7ed991397f8a0cf8a98e979bda95'],
 split:['0568b74d1ad6de3bd097bc9c4d7d31201e6bf2ea8ecf5219422b711473318c2c','3c6162dd66917a8180fcb09c8d0fe8156e3b1c9af977bd1c26a65393b6f5be9f']
};
function archived(family,slot){
 check(['direct','split'].includes(family)&&[1,2].includes(slot));
 const pin=pins[family][slot-1];
 check(digest(pin));
 const path=new URL('../evidence/waf-107-'+family+'-'+slot+'.json',import.meta.url);
 const text=readFileSync(path,'utf8').replaceAll('\r\n','\n');
 check(hash(text)===pin);
 return JSON.parse(text);
}
function profile(family){
 check(['direct','split'].includes(family));
 const {version,build,modules,detached,service}=splitWaf107();
 check(version==='17.5.1.6'&&build==='0.0.25'&&modules==='asm,ltm');
 const direct=family==='direct';
 const scope=direct?wafPolicyFixture():wafBindFixture();
 const base={result:'OBSERVED',status:'RESTORED',scope,version,build,modules};
 const step=direct?'waf-policy':'waf-split';
 const actions=['BEGIN','CREATE',...direct?['MODE disabled transparent']:['ATTACH','DETACH'],'REMOVE','RESTORED no'];
 const result=direct?{...base,family:step,method:'tmsh-create',proposal:hash(detached.change),inverse:hash(detached.rollback),
  requested:'disabled',observed:'disabled',enforcementMode:'transparent',matched:true,exportModeCompared:true,
  identityVerified:true,policyContentVerified:false,offlineRollbackVerified:true,postStateInverse:'CLEAN',
  inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,serviceAttached:false,
  trafficVerified:false,productionApproved:false,deploymentEnabled:false}:
  {...base,policy:hash(detached.change),proposal:hash(service.change),inverse:hash(service.rollback),remove:hash(detached.rollback),
   enforcementModes:['transparent','transparent','transparent'],policyUnchanged:true,postStateInverses:['CLEAN','CLEAN'],
   reconciled:false,cleanup:true,disposableCopy:true,strictService:'REVIEW',offlineRollbackVerified:false,
   trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 return {step,actions,result,target:direct?wafPolicyTarget:wafBindTarget};
}
function decode(bytes){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=16384);
 const parsed=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(parsed))));
 return parsed;
}
function validateRow(row,slot,{actions,result}){
 const {started,guards,finished,grant}=row;
 check(Array.isArray(guards)&&guards.length===actions.length);
 const stamps=[started,...guards,finished];
 check(stamps.every((n,i)=>time(n)&&(!i||n>stamps[i-1]))&&finished-guards.at(-1)>=3000&&finished-started<2700000);
 check(digest(grant)&&digest(row.trial)&&row.trial!==grant&&typeof row.source==='string'&&/^[a-f0-9]{40}$/.test(row.source));
 const identity=slot===2?{source,trial}:{source:row.source,trial:row.trial};
 check(same(row,{version:'1.07',...identity,slot,grant,started,guards,finished,
  grantClosed:true,managementRestored:true,baselineMatched:true,result}));
}
function pair(first,second,spec){
 validateRow(first,1,spec);
 validateRow(second,2,spec);
 check(first.finished<second.started&&new Set([first.grant,second.grant,first.trial,second.trial]).size===4);
 return {version:'1.07',trials:[first,second]};
}

// Supply compact grant and event Buffers. File keys are the part between
// trial-<grant digest>- and .json. Only slot 2 may be reduced here. Slot 1
// always comes from the previously checked operation-specific archive.
export function verifyWafReceipt(grantBytes,side,family,files,proof){
 try{
  check(arguments.length===5&&side==='2');
  const spec=profile(family),{step,actions,result,target}=spec,key=step+side;
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(grant.code===trial&&names(proof,'source closure before after')&&proof.source===source);
  const {closure,before,after}=proof;
  check(Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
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
  check(time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
  const {inventory,journalDigest,pair:targets}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(targets)&&targets.length===2&&targets.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   targets[0][1]!==targets[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=target(grant,side,step);
  check(before!==after&&same(ref,before)&&same(ref,after));
  const row={version:'1.07',source,slot:2,grant:id,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
  pair(archived(family,1),row,spec);
  return row;
 }catch{return fail()}
}

// Recompute from private inputs. Never accept a requester-supplied summary.
export function assembleWafPair(grantBytes,side,family,files,proof){
 try{
  check(arguments.length===5);
  const second=verifyWafReceipt(grantBytes,side,family,files,proof);
  return pair(archived(family,1),second,profile(family));
 }catch{return fail()}
}
export function matchesWafReceipts(record,family){
 try{
  check(arguments.length===2);
  return same(record,pair(archived(family,1),archived(family,2),profile(family)));
 }catch{return false}
}
