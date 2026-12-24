// Reproduce with node test/rc88-behavior.mjs. Read fixed local evidence only.
// Compare raw declaration digests, never sample labels or similar object names.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {cases86,pin86} from './rc86-cases.mjs';
import {teardown} from './qualification-recovery.mjs';
import captured from './rc86-live.json' with {type:'json'};
import recoveries from './rc46-recovery.json' with {type:'json'};
import {verifiedAlternative,warningExamples} from '../public/verified-alternatives.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const receipts=['rc29-traffic','rc30-asm-traffic','rc30-combined-traffic','rc30-firewall-traffic',
 'rc30-ltm-traffic','rc32-traffic','rc49-traffic','rc50-live','rc51-live','rc52-live'];
const version='17.5.1.6',build='0.0.25',base='sys global-settings { hostname lab.example.invalid }\n';
const tasks=['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment'];
const pool='/Common/qa_pool';
const members=['/Common/qa_a:8443','/Common/qa_b:8443'];

const historicalModules=input=>input.module.startsWith('context86/')?'asm,gtm,ltm':'asm,ltm';
export function recordedRemoval(input,modules,records){
 const digest=hash(input.text);
 assert.equal(digest,input.sha256);
 if(modules!==historicalModules(input))return null;
 const key=[version,build,modules,digest].join('/');
 const hits=records.filter(r=>r[0]===key);
 if(!hits.length)return null;
 const objects=teardown(input.text).split('\n').length;
 assert.deepEqual(hits,[[key,'live',objects]]);
 return {source:'rc46-recovery',modules,objects};
}

function localWorker(){
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),context);
 return async data=>{
  context.result=null;
  await context.onmessage({data:{mode:1,strict:true,target:version,base,change:'',network:'',...data}});
  assert.equal(context.result?.native_verified,false);
  return context.result;
 };
}

async function exercise(run,input,original){
 const {text:change}=input;
 const port=Number(change.match(/ destination \/Common\/198\.51\.100\.91:(80|443) /)[1]);
 const flow=JSON.stringify({source:'192.0.2.8',destination:'198.51.100.91',port,protocol:'tcp'});
 const result=await run({change,flow});
 const route=result.flow.after;
 assert.equal(result.flow.before.outcome,'NO_MATCH');
 assert.equal(route.virtual,'/Common/qa_service');
 assert.equal(route.match.exact_port,true);
 assert.equal(route.matching_listeners,1);
 for(const patch of [{source:'192.0.2.9'},{port:65000},{protocol:'udp'},{destination:'198.51.100.92'}]){
  const trace=await run({change,flow:JSON.stringify({...JSON.parse(flow),...patch})});
  assert.equal(trace.flow.after.outcome,patch.source?route.outcome:'NO_MATCH');
  assert.equal(trace.flow.after.virtual,patch.source?route.virtual:null);
 }
 const waf=change.includes('asm policy '),rate=change.includes('rate-limit ');
 if(original||waf||rate){
  assert.equal(result.status,'REVIEW');
  assert.equal(result.change_report.decision,'BLOCK');
  assert.equal(result.rollback_gate.verified,false);
  if(!original)assert.ok(result.findings.some(f=>f.code==='FLOW_REVIEW'));
 }else{
  assert.equal(result.status,'PASS');
  assert.equal(result.rollback_gate.verified,true);
 }
 if(!original)assert.equal(result.flow.rollback.matches_modeled_path,true);
 const trace={port,virtual:route.virtual,outcome:route.outcome,flowStatus:result.status,
  admission:rate?'LIVE_COUNTERS_REQUIRED':'UNTESTED',outage:null};
 if(waf){
  assert.equal(route.outcome,'UNRESOLVED_POLICY');
  assert.ok(route.profiles.includes('/Common/websecurity'));
  // An ASM control is outside the HTTP forwarding interpreter. Even
  // an unconditional rule must not be presented as a selected route.
  assert.equal(route.rules_checked.length,0);
  assert.equal(Object.hasOwn(route,'rule'),false);
  assert.equal(route.pool,null);
  assert.equal(route.members.length,0);
  return {...trace,policy:route.policy,enforcement:'UNTESTED'};
 }
 assert.equal(route.outcome,'POOL');
 assert.equal(route.pool,pool);
 assert.deepEqual(Array.from(route.members,m=>m.member),members);
 assert.equal(route.warnings.some(w=>w.includes('live connection and rate counters')),rate);
 const outage=[];
 for(const down of ['',...members,pool,'']){
  const q={operation:'resilience',base:change,flow,network:'',down};
  const sample=await run({mode:11,base:JSON.stringify(q)});
  const eligible=members.filter(m=>m!==down&&down!==pool);
  assert.equal(sample.priority_or_threshold_review,change.includes('min-active-members '));
  assert.equal(sample.status,eligible.length?'REVIEW':'FAIL');
  assert.equal(sample.eligible_before,2);
  assert.equal(sample.eligible_after,eligible.length);
  assert.deepEqual(Array.from(sample.members).filter(m=>m.eligible_after).map(m=>m.member),eligible);
  outage.push({down:down||null,eligible});
 }
 return {...trace,pool,outage};
}

export async function assessBehavior(){
 const inputs=cases86(),run=localWorker();
 assert.equal(hash(JSON.stringify(recoveries)),'c90b117ac5dbf67f14190b74345ab2c2ff0744a604e2a97f24983fc080e529d9');
 assert.equal(captured.version,version);
 assert.equal(captured.build,build);
 assert.equal(captured.review.profile,'asm,ltm');
 assert.equal(captured.review.mode,'verify-merge');
 assert.equal(captured.review.suite,pin86);
 assert.equal(captured.review.unchanged,true);
 assert.equal(captured.review.rows.length,inputs.length);
 // The historical HTTP exercises use other fixtures or omit a declaration
 // digest. If one gains a matching digest, stop for an explicit scope review.
 const files=receipts.map(name=>[name+'.json',JSON.parse(readFileSync(new URL(name+'.json',import.meta.url),'utf8'))]);
 const archive=JSON.stringify(files);
 assert.equal(hash(archive),'167172aea8bcaba686106a01ddf3e97b0ce65e323ad62f9f95e48e163f48a93f');
 const originals=tasks.flatMap(task=>warningExamples(task).map(r=>({...r,task})));
 const sourceIds=new Set(originals.map(r=>r.index));
 assert.equal(sourceIds.size,47);
 const cases=[];
 for(const input of inputs){
  const {index,sha256}=input;
  assert.deepEqual(captured.review.rows[index],{index,sha256,status:'ACCEPTED',exit:0,codes:[]});
  assert.ok(!archive.includes(sha256),'Review traffic evidence for an exact declaration match');
  const modules=historicalModules(input);
  cases.push({index,sha256,modules,role:sourceIds.has(index)?'warning':'alternative',
   mergeProfile:captured.review.profile,recordedRemoval:recordedRemoval(input,modules,recoveries),
   traffic:'NO_EXACT_RECEIPT',offline:await exercise(run,input,sourceIds.has(index))});
 }
 const pairs=[];
 for(const {index,task,text} of originals){
  assert.equal(inputs[index].text,text);
  const original=await run({change:text});
  const alt=await verifiedAlternative(text,original,change=>run({change}));
  assert.equal(alt.source,index);
  assert.equal(alt.candidate,inputs[alt.destination].text);
  assert.equal(cases[alt.destination].role,'alternative');
  assert.equal(cases[alt.destination].modules,cases[index].modules);
  pairs.push({task,original:index,alternative:alt.destination,requiredTest:alt.behavior});
 }
 assert.equal(new Set(pairs.map(p=>p.alternative)).size,22);
 return {version,build,trafficArchives:receipts,cases,pairs,
  scope:'Synthetic routing and candidate eligibility only. Pool health, timing, priority activation, rate enforcement and WAF decisions require live traffic.',
  deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await assessBehavior(),null,2));
