// Independent, offline rehearsal of the fixed split trial only. No guest
// access, no change to the generic verifier, receipt or eligibility gates.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {splitWaf107} from './waf107-split.mjs';
import {matchesWafReceipts} from './waf107-receipt.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const check=ok=>{if(!ok)throw Error('WAF_GRAPH_UNCONFIRMED')};
const parent='asm policy /Common/qa_guard';
const profile='ltm profile server-ssl /Common/qa_guard_tls',control='ltm policy /Common/qa_enforce';
const a='ltm node /Common/qa_a',b='ltm node /Common/qa_b';
const pool='ltm pool /Common/qa_pool',listener='ltm virtual /Common/qa_service';
// Priority breaks ties only among objects with no remaining dependents.
// All built-ins are immutable assumptions of this fixture. A changed
// built-in on another VE is outside this rehearsal.
const graph=new Map([
 [parent,[]],[profile,[]],[control,[parent]],[a,[]],[b,[]],[pool,[a,b]],[listener,[control,pool,profile]]
]);
const priority=[listener,control,pool,profile,a,b];
const baseline='sys global-settings { hostname lab.example.invalid }\n';
function record(){
 return {version:'1.07',trials:[1,2].map(slot=>JSON.parse(readFileSync(
  new URL('../evidence/waf-107-split-'+slot+'.json',import.meta.url),'utf8')))};
}
function simulate({detached,service},result){
 check(result.policy===hash(detached.change)&&result.proposal===hash(service.change)&&
  result.inverse===hash(service.rollback)&&result.remove===hash(detached.rollback));
 check(detached.base===baseline&&detached.rollback==='delete '+parent&&
  detached.declaration===parent+' { active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8 }\n'&&
  service.base===baseline+detached.declaration);
 const rows=new Map();
 const snapshot=()=>baseline+[...rows.values()].join('');
 function add(key,line){
  check(graph.has(key)&&!rows.has(key)&&line.startsWith(key+' { ')&&line.endsWith(' }\n')&&
   graph.get(key).every(k=>rows.has(k)));
  rows.set(key,line);
 }
 function removable(key){
  return rows.has(key)&&![...rows.keys()].some(k=>graph.get(k).includes(key));
 }
 add(parent,detached.declaration);
 check(snapshot()===service.base);
 const lines=service.change.split('\n');
 check(lines.pop()===''&&lines.length===priority.length);
 for(const line of lines)add(line.slice(0,line.indexOf(' { ')),line+'\n');
 const attached=snapshot();
 check(rows.size===graph.size&&attached===service.base+service.change);
 const undo=[];
 while(rows.size>1){
  const key=priority.find(removable);
  check(key&&rows.delete(key));
  undo.push('delete '+key);
 }
 // Only the detached parent survives the service inverse. Remove it as
 // an independent step because this model began with the create above.
 check(undo.join('\n')===service.rollback&&snapshot()===service.base&&removable(parent));
 check(rows.delete(parent)&&snapshot()===detached.base);
 return {attachedModel:hash(attached),detachedModel:hash(service.base),restoredModel:hash(snapshot()),
  serviceInverse:hash(undo.join('\n')),serviceDeletes:undo.length,retainedParent:true,parentDeletes:1};
}

export function rehearseWafGraph107(spec,archive){
 check(arguments.length===2&&same(spec,splitWaf107())&&matchesWafReceipts(archive,'split'));
 const trials=archive.trials.map(({slot,result})=>{
  check(result.strictService==='REVIEW'&&!result.offlineRollbackVerified&&result.policyUnchanged&&
   same(result.enforcementModes,['transparent','transparent','transparent'])&&
   same(result.postStateInverses,['CLEAN','CLEAN'])&&result.cleanup&&!result.reconciled);
  return {slot,historicalStrictService:result.strictService,historicalOfflineRollbackVerified:result.offlineRollbackVerified,
   observedPostStateInverses:result.postStateInverses.slice(),model:simulate(spec,result)};
 });
 check(same(trials[0].model,trials[1].model));
 return {scope:'SPLIT_DECLARED_GRAPH_ONLY',fixedGraphRollbackVerified:true,trials,
  deviceDumpReplayed:false,trafficVerified:false,policyContentVerified:false,deploymentEnabled:false};
}
export function archivedWafGraph107(){
 check(!arguments.length);
 return rehearseWafGraph107(splitWaf107(),record());
}
