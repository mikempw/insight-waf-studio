// Exact detached-listener trial receipts only. Never admit a free-form
// attachment, user-supplied Tcl, unrelated listener, or composite plan.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {pairedAttachment107} from '../public/ve-scope107.mjs';
import {rule107} from './rule107-inventory.mjs';

const key='ltm virtual /Common/qa_vip';
export const attachment107=Object.freeze({module:'irules',task:'Rule attachment',kind:'ltm virtual',
 object:'/Common/qa_vip',value:'/Common/qa_rule',key,command:'modify '+key+' rules { /Common/qa_rule }',
 extension:true,create:false,family:'paired107',id:'attach'});
export const attachmentUndo='modify '+key+' rules none';
const pin='56806309a67f0e376e5b1d43565fcc0e0871a42d42ccf05e7268d4ae07b95e5f';
const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const check=ok=>{if(!ok)throw Error('ATTACHMENT_UNQUALIFIED')};
const numbered=prefix=>Array.from({length:8},(_,i)=>prefix+i);
const events=['RULE',...numbered('SETUP'),'HTTP BEFORE','ATTACH','HTTP ATTACHED','DETACH',
 'HTTP DETACHED',...numbered('CLEANUP'),'REMOVE'];

export function attachmentEndpoint(service,policy){
 return arguments.length===2&&service==='198.18.77.3'&&policy?.before===hash('A')&&policy.after===policy.before;
}

export function qualifiedAttachment(rows,inverse){
 check(arguments.length===2&&pairedAttachment107===true&&same(rows,[attachment107])&&same(inverse,[attachmentUndo])&&digest(pin));
 const raw=readFileSync(new URL('../evidence/attachment-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(raw)===pin);
 const record=JSON.parse(raw);
 const {trials}=record;
 check(same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2);
 const scope=trials[0].result.scope;
 check(digest(scope)&&trials[0].grant!==trials[1].grant);
 let previous=0;
 for(const [i,t] of trials.entries()){
  const {source,grant,trial,started,guards,finished}=t;
  check(typeof source==='string'&&/^[a-f0-9]{40}$/.test(source)&&digest(grant)&&digest(trial)&&
   trials.every(row=>row.grant!==trial)&&Array.isArray(guards)&&guards.length===28);
  const times=[previous,started,...guards,finished];
  check(times.every((stamp,j)=>Number.isSafeInteger(stamp)&&(!j||stamp>times[j-1]))&&
   finished-guards.at(-1)>=3000&&finished-started<2700000);
  previous=finished;
  check(same(t,{source,slot:i+1,disposableCopy:true,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result:{
    result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:['asm,ltm','apm,ltm'][i],
    scope,forward:hash(attachment107.command),inverse:hash(attachmentUndo),rule:hash(rule107.merge),
    events,samples:Array(3).fill('A'.repeat(16)),postStateInverse:'CLEAN',ruleRetained:true,
    cleanup:true,disposableCopy:true,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}
