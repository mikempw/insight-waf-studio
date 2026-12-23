import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {diagnoseFirstUse} from '../lib/first-use-diagnostic.mjs';
import {singletons} from './rc46-platform.mjs';
import recorded from './rc52-live.json' with {type:'json'};

const sha=s=>createHash('sha256').update(s).digest('hex');
const always='FIRST_USE_REQUIRES_LIVE_RECOVERY';
function fixture(kind){
 const plan={kind,started:100,target:sha(kind),baseline:sha('before'),changed:sha('after'),servicePlan:sha('probe')};
 const analytics=kind==='analytics';
 const trace=['baseline','apply','changed','inverse','restored','service','final'].map((stage,i)=>{
  const base={kind,stage,target:plan.target,at:101+i};
  if(stage==='service')return {...base,servicePlan:plan.servicePlan,failedAttempts:0,
   samples:recorded.sessions.find(r=>r.scenario==='normal').samples.restored};
  if(stage==='apply'||stage==='inverse')return {...base,reply:'CONFIRMED'};
  const edited=stage==='changed';
  return {...base,version:'17.5.1.6',build:'0.0.25',ha:'Standalone',ready:true,settled:true,
   active:true,load:'full-config-load-succeed',running:edited?plan.changed:plan.baseline,
   modules:analytics?'apm,ltm':edited?'asm,ltm,sslo':'asm,ltm',entry:edited?'configured':'absent',
   ...analytics?{protocol:edited?'tcp':'none',addresses:edited?'192.0.2.18':'none',port:edited?514:0}
    :{level:edited?'nominal':'none',allocated:edited}};
 });
 return {plan,trace};
}
function check({plan,trace},reasons=[],now=110){
 assert.deepEqual(diagnoseFirstUse(plan,trace,now),{decision:'BLOCK',reasons:[always,...reasons],
  nativeVerified:false,rollbackVerified:false,deploymentEnabled:false});
}
for(const kind of ['analytics','sslo']){
 test(kind+' synthetic interruptions at every prefix never grant rollback',()=>{
  const {plan,trace}=fixture(kind);
  check({plan,trace});
  for(let i=0;i<trace.length;i++){
   check({plan,trace:trace.slice(0,i)},['MISSING_'+trace[i].stage.toUpperCase()]);
   const copy=structuredClone(trace);
   copy[i].target=sha('other');
   check({plan,trace:copy},['TRACE_MISMATCH']);
  }
  for(const i of [1,3]){
   const copy=structuredClone(trace);
   copy[i].reply='LOST';
   check({plan,trace:copy},['UNCERTAIN_'+trace[i].stage.toUpperCase()]);
  }
 });
 test(kind+' RC.52 empty entry, drift and synthetic service loss remain distinct',()=>{
  for(const [index,patch,reason] of [
   [0,{entry:'configured'},'ENTRY_MISMATCH'],[0,{modules:'ltm'},'PROFILE_DRIFT'],
   [2,{active:false},'NOT_READY'],[2,{running:sha('partial')},'FULL_STATE_MISMATCH'],
   [4,{settled:false},'NOT_READY'],[4,{entry:'empty'},'RESIDUAL_OBJECT'],
   [4,{running:sha('raw-drift'),maskedBaselineMatches:true},'FULL_STATE_MISMATCH'],
   [5,{samples:'A'.repeat(15)},'SERVICE_UNCONFIRMED'],[5,{failedAttempts:1},'SERVICE_UNCONFIRMED'],
   [5,{servicePlan:sha('other')},'SERVICE_UNCONFIRMED'],[6,{load:'failed'},'NOT_READY'],
   [6,{entry:'empty'},'RESIDUAL_OBJECT'],[6,{version:'other'},'PROFILE_DRIFT']
  ]){
   const f=fixture(kind);
   Object.assign(f.trace[index],patch);
   check(f,[reason]);
  }
  const f=fixture(kind);
  Object.assign(f.trace[4],{running:sha('empty-entry'),entry:'empty'});
  check(f,['FULL_STATE_MISMATCH','RESIDUAL_OBJECT']);
  check(fixture(kind),['STALE_FINAL'],30107);
  for(const index of [0,1,3,5,6]){
   const delayed=fixture(kind);
   for(const row of delayed.trace.slice(index))row.at+=30000;
   check(delayed,['STALE_READBACK'],30110);
  }
 });
}
test('each incomplete subset of the three Analytics fields is detected on both legs',()=>{
 for(const i of [2,4])for(let mask=1;mask<8;mask++){
  const f=fixture('analytics');
  for(const [bit,key] of ['protocol','addresses','port'].entries()){
   if(mask&(1<<bit))f.trace[i][key]=f.trace[i===2?0:2][key];
  }
  check(f,['FIELD_MISMATCH']);
 }
});
test('SSLO level and allocation must both settle',()=>{
 for(const [i,patch] of [[2,{allocated:false}],[2,{level:'none'}],[4,{allocated:true}],[4,{level:'nominal'}]]){
  const f=fixture('sslo');
  Object.assign(f.trace[i],patch);
  check(f,['PROVISION_MISMATCH']);
 }
});

test('shipped WASM keeps mixed changes and explicit default inverses blocked at first use',async()=>{
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='sys global-settings { hostname lab.example.invalid }';
 const node='create ltm node /Common/qa_example address 192.0.2.9';
 const cases=[...singletons.values()].filter(([q])=>q.startsWith('analytics ')||q==='sys provision sslo level');
 assert.equal(cases.length,2);
 for(const [,,apply,inverse] of cases)for(const strict of [true,false]){
  for(const commands of [[node,apply],[apply,node],[apply,inverse],[node,apply,inverse,'delete ltm node /Common/qa_example']]){
   await c.onmessage({data:{mode:7,strict,base,network:'',change:commands.join('\n'),target:'17.5.1.6'}});
   assert.equal(c.result.native_verified,false);
   assert.equal(c.result.change_report.decision,'BLOCK');
   assert.equal(c.result.rollback_gate.verified,false);
   assert.ok(c.result.findings.some(f=>f.message.includes('absent from the baseline')));
  }
 }
});
