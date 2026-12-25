import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {routingCases} from './rc91-routing-cases.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import * as builder from '../public/rc91-routing-builder.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const cases=routingCases();
const inputs=sha(JSON.stringify(cases.map(row=>row.sha256)));

test('the routing selector reproduces all 123 fixed declarations and the original forecast input order',()=>{
 const plan=read('./rc91-routes-plan.json');
 assert.equal(sha(plan),'3f93ddddea41af030e048ef5749a18ca81c62a09468d8d2555bd65d6682802a4');
 const saved=JSON.parse(plan);
 assert.deepEqual(saved.profiles,profiles);
 assert.equal(saved.results.length,1);
 const [row]=saved.results;
 assert.equal(row.part,'routes');
 assert.equal(row.inputs,inputs);
 assert.equal(row.rows.length,2);
 assert.deepEqual(row.rows[0],row.rows[1]);
 assert.equal(row.rows[0].strict.length,123);
 assert.equal(row.rows[0].forecast.length,123);
 const groups={},labels=new Set();
 for(const {module,text,sha256} of cases){
  const id=module.split('/')[1],entry=builder.routeForText(text);
  assert.equal(sha(text),sha256);
  assert.equal(entry.id,id);
  assert.equal(entry.group,id.split('-')[0]);
  assert.ok(entry.label&&!entry.label.includes('undefined'));
  groups[entry.group]=(groups[entry.group]??0)+1;
  labels.add(entry.group+'/'+entry.label);
  assert.equal(builder.routeForText(text+'\n'),null);
  for(const profile of profiles){
   const draft=builder.routingDraft(id,profile);
   assert.ok(Object.isFrozen(draft)&&Object.isFrozen(draft.request));
   assert.equal(draft.text,text);
   assert.equal(draft.base,modeledBaseline(profile));
   assert.equal(draft.profile,profile);
   assert.equal(draft.deploymentEnabled,false);
   assert.deepEqual(draft.request,{hostname:'shop.example.invalid',uri:'/shop/cart',destination:'198.51.100.96',port:80});
  }
 }
 assert.deepEqual(groups,{path:20,host:20,both:20,match:25,order:14,fields:12,rule:12});
 assert.equal(labels.size,123);
 assert.throws(()=>routingCases('extra'));
 assert.throws(()=>builder.routingDraft('path-standard','__proto__'));
 assert.throws(()=>builder.routingDraft('host-unknown-case',profiles[0]));
});

test('every rejected routing example maps to a distinct accepted declaration on both profiles',async()=>{
 assert.equal(sha(read('./rc91-ve-matrix-routes.json')),'9a3b1f317d211708075ac8a1b3f48fa57407f1aa5bfea7058308fb401fe62903');
 const receipt=await readObservation('routes');
 assert.equal(receipt.inputs,inputs);
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 const byHash=new Map(cases.map(row=>[row.sha256,row]));
 for(const {module,text,index} of cases){
  const id=module.split('/')[1];
  const accepted=receipt.reports.every(rows=>rows[index][1]==='ACCEPTED');
  for(const profile of profiles){
   const {base}=builder.routingDraft(id,profile);
   const pair=await serviceComparison(base,text,profile);
   if(accepted){
    assert.equal(pair,null,id);
    continue;
   }
   assert.ok(Object.isFrozen(pair)&&pair,id);
   assert.equal(pair.eligible,false);
   assert.equal(pair.rollbackVerified,false);
   assert.equal(pair.deploymentEnabled,false);
   assert.ok(pair.advice.trim());
   const fixed=byHash.get(pair.sha256);
   assert.ok(fixed&&fixed.index!==index,id);
   assert.equal(pair.text,fixed.text);
   assert.deepEqual(builder.routingAlternative(text),[pair.advice,pair.text]);
   assert.equal(builder.routingAlternative(text+'\n'),null);
   assert.deepEqual(pair.text.split('\n').slice(0,4),text.split('\n').slice(0,4));
   for(const rows of receipt.reports)assert.deepEqual(rows[fixed.index],[0,'ACCEPTED'],id);
   assert.equal(await serviceComparison(base+'\n',text,profile),null);
   assert.equal(await serviceComparison(base,text+'\n',profile),null);
   const renamed=text.replaceAll('/Common/route91_','/Common/private_example_');
   assert.equal(await serviceComparison(base,renamed,profile),null);
  }
 }
});

test('routing replay preserves original misses and checks six inverse omissions per strict pass',async()=>{
 const r=await serviceAudit(false,['routes']);
 assert.deepEqual(r.comparisons.routes,{
  counts:{ACCEPTED:144,MCPD_REJECTED:76,SYNTAX_REJECTED:22,INPUT_REJECTED:4},
  priorUnknown:210,priorDisagreements:6,priorFalsePass:0
 });
 assert.deepEqual([r.accepted,r.rejected,r.verified,r.negativeControls],[144,102,144,864]);
 assert.equal(Object.keys(r.corrections).length,51);
 assert.ok(Object.values(r.corrections).every(n=>n===2));
 assert.deepEqual([r.rehearsals.total,r.rehearsals.structural],[0,0]);
 for(const flag of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(r[flag],false);
});

// Rename the six declared objects and their references, leaving the stock
// profile paths and the deliberately missing strategy unchanged.
const rename=text=>text.replaceAll(/\/Common\/route91_(?=main|shop|routes|vip)/g,'/Common/example_');
function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.value=structuredClone(v)};
 runInNewContext(read('../public/'+name),ctx);
 return async data=>{
  ctx.value=null;
  await ctx.onmessage({data});
  assert.ok(ctx.value&&!ctx.value.error,ctx.value?.error);
  return ctx.value;
 };
}
const strict=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');
async function synthetic(profile,change,risk=null){
 const base=modeledBaseline(profile),target='17.5.1.6';
 const tx=await strict({base,change,target,mode:1,strict:true,network:''});
 const model=await predict({base,change,target});
 assert.equal(model.proposal,sha(change));
 assert.equal(model.baseline,sha(base));
 assert.equal(model.strict,tx.status);
 assert.deepEqual(model.findings,tx.findings.map(f=>f.code));
 assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
 for(const key of ['nativeVerified','eligible','deploymentEnabled'])assert.equal(model[key],false);
 const bound=bindForward(tx,model);
 if(tx.status==='FAIL'){
  assert.equal(bound,null);
  assert.equal(model.result.prediction,'REJECTION_RISK');
 }else{
  assert.equal(bound.source,'RUST_MODEL');
  assert.equal(bound.prediction,model.result.prediction);
  assert.equal(bound.blocked,tx.status!=='PASS'||!!risk);
  if(risk){
   assert.equal(tx.status,'PASS');
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.equal(tx.change_report.factors[0].code,risk);
   assert.equal(tx.change_report.factors[0].points,80);
  }
  assert.equal(bound.eligible,false);
 }
 assert.equal(builder.routeForText(change),null);
 const result=await recordedMerge(base,change,profile,target,tx);
 assert.equal(result.match,false);
 assert.equal(result.eligible,false);
 assert.notEqual(result.comparison.source,'INVALID');
 assert.notEqual(result.comparison.source,'RECORDED_VE');
 return model;
}

test('synthetic renamed objects retain the expected forecast without inheriting appliance evidence',async()=>{
 const {reports}=await readObservation('routes');
 for(const [p,profile] of profiles.entries()){
  const counts={};
  for(const {index,text,module} of cases){
   const change=rename(text);
   const risk=[3,23,43].includes(index)?'POLICY_DRAFT':[86,95,96].includes(index)?'POLICY_SHADOW':
    [88,89,90].includes(index)?'POLICY_ORDINAL':({
     110:'POLICY_URI_HOST',114:'POLICY_MULTIPLE_FORWARD',115:'POLICY_ACTION_INDEX',
     116:'POLICY_CONDITION_INDEX',118:'POLICY_SELECT'
    })[index]??null;
   const model=await synthetic(profile,change,risk);
   const accepted=reports[p][index][1]==='ACCEPTED';
   const expected=accepted?(model.strict==='PASS'?'MODELED_PASS':'ACCEPTANCE_POSSIBLE'):'REJECTION_RISK';
   assert.equal(model.result.prediction,expected,module);
   if(!accepted)assert.equal(model.strict,'FAIL',module);
   if([16,19,36,39,56,59].includes(index)){
    const missingPool=index%20===16;
    assert.deepEqual(reports[p][index],[1,'MCPD_REJECTED',missingPool?'010716e5':'010716f2']);
    assert.equal(model.strict,'FAIL',module);
    assert.ok(model.findings.includes(missingPool?'UNRESOLVED':'WAF_MISSING_FALLBACK'));
   }
   const key=model.strict+'_'+expected;
   counts[key]=(counts[key]??0)+1;
  }
  assert.deepEqual(counts,{PASS_MODELED_PASS:72,FAIL_REJECTION_RISK:51});
 }
});

test('a missing custom strategy in the modeled Common partition blocks a renamed service',async()=>{
 for(const profile of profiles){
  const original=rename(builder.routingDraft('path-standard',profile).text);
  const change=original.replace('/Common/first-match','/Common/custom');
  assert.notEqual(change,original);
  const model=await synthetic(profile,change);
  assert.equal(model.strict,'FAIL');
  assert.equal(model.result.prediction,'REJECTION_RISK');
  assert.ok(model.findings.includes('POLICY_STRATEGY_REFERENCE'));
 }
});

test('single literal best and all matches retain an inverse when hosts, paths and endpoints change',async()=>{
 for(const profile of profiles)for(const selector of ['path','host','both'])for(const strategy of ['best','all']){
  const id=selector+'-'+strategy;
  const original=rename(builder.routingDraft(id,profile).text);
  const change=original.replace('198.51.100.96:80','198.51.100.97:8001')
   .replace('values { /shop }','values { /other }')
   .replace('shop.example.invalid','invoice.example.invalid');
  const model=await synthetic(profile,change);
  assert.equal(model.strict,'PASS',id);
  assert.equal(model.result.prediction,'MODELED_PASS',id);
 }
});

test('renamed draft conditions retain a verified removal and a publication block',async()=>{
 for(const profile of profiles){
  const draft=rename(builder.routingDraft('path-draft',profile).text);
  const model=await synthetic(profile,draft.replace('/shop','/store'),'POLICY_DRAFT');
  assert.equal(model.result.prediction,'MODELED_PASS');
  const ambiguous=await synthetic(profile,draft.replace('/shop','/store/../shop'));
  assert.equal(ambiguous.strict,'FAIL');
  assert.equal(ambiguous.result.prediction,'REJECTION_RISK');
 }
});

test('synthetic policy combinations outside the advisory grammar stay unknown',async()=>{
 for(const profile of profiles)for(const [id,from,to] of [
  ['path-best','http-uri path','http-uri all'],
  ['path-best','/Common/http { }','/Common/http { context all }'],
  ['path-draft','/shop','/store /outlet'],['path-standard','starts-with','unrecognized'],
  ['path-standard','forward select','forward request reset'],
  ['fields-bad-path','host equals','host starts-with'],
  ['rule-duplicate-actions','1 { forward select','2 { forward select'],
  ['rule-duplicate-action-id','forward select pool /Common/example_main','forward select pool /Common/example_shop'],
  ['rule-duplicate-condition-id','http-host host equals','http-host host contains'],
  ['path-standard','/Common/first-match','/Tenant/custom']
 ]){
  const original=rename(builder.routingDraft(id,profile).text);
  const change=original.replace(from,to);
  assert.notEqual(change,original);
  const model=await synthetic(profile,change);
  assert.equal(model.strict,'REVIEW',id);
  assert.equal(model.result.prediction,'UNKNOWN',id);
 }
});
