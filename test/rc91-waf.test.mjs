import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {wafCases} from './rc91-waf-cases.mjs';
import {guardsCases} from './rc91-guards-cases.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {wafDraft,wafForText} from '../public/rc91-waf-builder.mjs';
import {wafAlternative} from '../public/rc91-waf-alternatives.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sets={waf:wafCases(),guards:guardsCases()};
const parts=Object.keys(sets);
const cases=Object.values(sets).flat();
const inputs=part=>sha(JSON.stringify(sets[part].map(r=>r.sha256)));
const rename=text=>text.replaceAll('/Common/waf91_','/Common/example_guarded_');

test('the WAF builder reproduces both frozen plans and binds requests to HTTP or client TLS',()=>{
 for(const [part,size,pin] of [
  ['waf',99,'32f9a9c6ed39009bcfa478e12966c8e5e1cd6fa46a88d2e7a56ca3caa3b6754e'],
  ['guards',81,'4bc4418e30f5c26639e9ce71ba19ad99507d06a58cd42378bcaa35793bdcdca1']
 ]){
  const plan=read('./rc91-'+part+'-plan.json');
  assert.equal(sha(plan),pin);
  const saved=JSON.parse(plan);
  assert.deepEqual(saved.profiles,profiles);
  assert.equal(saved.results.length,1);
  const [row]=saved.results;
  assert.equal(row.part,part);
  assert.equal(row.inputs,inputs(part));
  assert.equal(row.rows.length,2);
  assert.deepEqual(row.rows[0],row.rows[1]);
  assert.equal(row.rows[0].strict.length,size);
  assert.equal(row.rows[0].forecast.length,size);
 }
 const groups={},labels=new Set();
 for(const {module,text,sha256} of cases){
  const id=module.split('/')[1],entry=wafForText(text);
  assert.equal(sha(text),sha256);
  assert.equal(entry.id,id);
  assert.equal(entry.group,id.split('-')[0]);
  assert.ok(entry.label&&!entry.label.includes('undefined'));
  groups[entry.group]=(groups[entry.group]??0)+1;
  labels.add(entry.group+'/'+entry.label);
  assert.equal(wafForText(text+'\n'),null);
  for(const profile of profiles){
   const draft=wafDraft(id,profile);
   assert.ok(Object.isFrozen(draft)&&Object.isFrozen(draft.request));
   assert.equal(draft.text,text);
   assert.equal(draft.base,modeledBaseline(profile));
   assert.equal(draft.profile,profile);
   assert.equal(draft.deploymentEnabled,false);
   const port=text.includes('/Common/clientssl { context clientside }')?443:80;
   assert.deepEqual(draft.request,{hostname:'shop.example.invalid',uri:'/shop/cart',destination:'198.51.100.97',port});
   assert.ok(text.includes(' destination /Common/198.51.100.97:'+port+' '));
  }
 }
 assert.deepEqual(groups,{combined:58,separate:54,conditional:48,global:20});
 assert.equal(labels.size,180);
 assert.equal(new Set(cases.map(r=>r.sha256)).size,180);
 assert.throws(()=>wafCases('extra'));
 assert.throws(()=>guardsCases('extra'));
 assert.throws(()=>wafDraft('combined-standard','__proto__'));
 assert.throws(()=>wafDraft('conditional-no-such-case',profiles[0]));
});

async function observations(){
 const rows=[];
 for(const part of parts){
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,inputs(part));
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  for(const row of sets[part])rows.push({...row,outcomes:receipt.reports.map(r=>r[row.index])});
 }
 return rows;
}

test('all WAF rejections have a paired accepted alternative preserving pools, layout and transport',async()=>{
 assert.equal(sha(read('./rc91-ve-matrix-waf.json')),'6e0c629d7e768d5f26dc8e55d325d13f38b6159867d88e4e4d8857ef45c0776a');
 assert.equal(sha(read('./rc91-ve-matrix-guards.json')),'7a93ceda8c32c9b82fa4bd57f0157cc7fc55c9fcfbd178c890bfd5f0aabb4889');
 const rows=await observations(),byHash=new Map(rows.map(r=>[r.sha256,r]));
 assert.equal(rows.filter(r=>r.module.startsWith('waf/')&&r.outcomes[0][2]==='0107172c').length,49);
 for(const {module,text,outcomes} of rows){
  const id=module.split('/')[1];
  const accepted=outcomes.every(r=>r[1]==='ACCEPTED');
  for(const profile of profiles){
   const {base,group,request}=wafDraft(id,profile);
   const pair=await serviceComparison(base,text,profile);
   if(accepted){
    assert.equal(pair,null,id);
    continue;
   }
   assert.ok(pair&&Object.isFrozen(pair),id);
   assert.equal(pair.eligible,false);
   assert.equal(pair.rollbackVerified,false);
   assert.equal(pair.deploymentEnabled,false);
   assert.ok(pair.advice.trim());
   const fixed=byHash.get(pair.sha256);
   assert.ok(fixed&&fixed.module!==module,id);
   assert.equal(pair.text,fixed.text);
   assert.deepEqual(wafAlternative(text),[pair.advice,pair.text]);
   assert.equal(wafAlternative(text+'\n'),null);
   assert.equal(wafForText(pair.text).group,group);
   assert.deepEqual(wafForText(pair.text).request,request);
   assert.deepEqual(pair.text.split('\n').slice(0,4),text.split('\n').slice(0,4));
   assert.deepEqual(fixed.outcomes,[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   if(id===group+'-disable')assert.equal(wafForText(pair.text).id,group+'-except-shop');
   if(id==='combined-guard-pool-only'){
    assert.equal(wafForText(pair.text).id,'combined-guard-pool-and-waf');
    assert.equal(pair.text,text.replace('0 { forward select pool /Common/waf91_main }',
     '0 { asm enable policy /Common/waf91_guard } 1 { forward select pool /Common/waf91_main }'));
   }
   assert.equal(await serviceComparison(base+'\n',text,profile),null);
   assert.equal(await serviceComparison(base,text+'\n',profile),null);
   assert.equal(await serviceComparison(base,rename(text),profile),null);
  }
 }
});

test('the fallback alone clears 38 observed rejections per VE and exposes eleven further dependencies',async()=>{
 const rows=await observations();
 const byText=new Map(rows.map(r=>[r.text,r]));
 for(const p of [0,1]){
  const counts={};
  for(const {module,text,outcomes} of rows){
   if(!module.startsWith('waf/')||outcomes[p][2]!=='0107172c')continue;
   const next=byText.get(text.replace(' } strategy /Common/',
    ' other { ordinal 1 actions { 0 { asm enable policy /Common/waf91_guard } } } } strategy /Common/'));
   assert.ok(next,module);
   const expected=module.endsWith('-missing-pool')?'010716e5':
    /-(no-websecurity|no-filters)$/.test(module)?'010716d9':null;
   assert.deepEqual(next.outcomes[p],expected?[1,'MCPD_REJECTED',expected]:[0,'ACCEPTED'],module);
   const result=expected??'ACCEPTED';
   counts[result]=(counts[result]??0)+1;
  }
  assert.deepEqual(counts,{ACCEPTED:38,'010716d9':9,'010716e5':2});
 }
});

test('strict WAF recovery, held structural checks, premature deletions and original misses remain distinct',async()=>{
 const r=await serviceAudit(false,parts);
 assert.deepEqual(r.comparisons.waf,{counts:{ACCEPTED:40,MCPD_REJECTED:158},
  priorUnknown:118,priorDisagreements:2,priorFalsePass:0});
 assert.deepEqual(r.comparisons.guards,{counts:{ACCEPTED:84,MCPD_REJECTED:72,SYNTAX_REJECTED:6},
  priorUnknown:94,priorDisagreements:6,priorFalsePass:0});
 assert.deepEqual([r.accepted,r.rejected,r.verified,r.negativeControls],[124,236,74,535]);
 assert.deepEqual(r.wafStructure,{held:50,omissions:367});
 assert.deepEqual(r.wafOrder,{policyFirst:73,poolFirst:41});
 assert.deepEqual([r.rehearsals.total,r.rehearsals.structural],[50,50]);
 assert.deepEqual(r.rehearsals.counts,{STRUCTURAL_ONLY:50});
 assert.equal(Object.keys(r.corrections).length,118);
 assert.ok(Object.values(r.corrections).every(n=>n===2));
 for(const key of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(r[key],false);
});

test('adding only a terminal ASM action repairs the three basic conditional layouts on both profiles',async()=>{
 const rows=await observations();
 const lookup=id=>rows.find(r=>r.module==='waf/'+id);
 for(const family of ['combined','separate','conditional']){
  const single=lookup(family+'-standard');
  const basic=lookup(family+'-default-enable');
  const exception=lookup(family+'-default-disable');
  for(const p of [0,1]){
   assert.deepEqual(single.outcomes[p],[1,'MCPD_REJECTED','0107172c']);
   assert.deepEqual(basic.outcomes[p],[0,'ACCEPTED']);
   assert.deepEqual(exception.outcomes[p],[0,'ACCEPTED']);
  }
  const insert=action=>single.text.replace(' } strategy /Common/',
   ' other { ordinal 1 actions { 0 { '+action+' } } } } strategy /Common/');
  assert.equal(basic.text,insert('asm enable policy /Common/waf91_guard'));
  assert.equal(exception.text,insert('asm disable'));
  // Acceptance alone cannot choose an exception for the customer.
  for(const profile of profiles){
   const pair=await serviceComparison(modeledBaseline(profile),single.text,profile);
   assert.ok(pair,single.module);
   assert.equal(pair.text,basic.text);
   assert.match(pair.advice,/unconditional|fallback/i);
   assert.equal(pair.eligible,false);
  }
 }
});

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
  const needsAsm=profile==='apm,ltm'&&tx.status==='PASS';
  assert.equal(bound.blocked,tx.status!=='PASS'||!!risk||needsAsm);
  assert.equal(tx.change_report.factors.some(f=>f.code==='ASM_PROVISIONING'),needsAsm);
  if(needsAsm){
   // A successful inverse verifies only the model. A renamed policy still
   // needs a readable ASM namespace on the target, with either inverse.
   const undo=tx.generated_rollback.script;
   const replay=await strict({base,change,target:target+'\n'+undo,mode:9,strict:true,network:''});
   assert.equal(replay.manual_rollback.matches_baseline,true);
   for(const run of [tx,replay]){
    assert.equal(run.status,'PASS');
    assert.equal(run.rollback_gate.verified,true);
    assert.equal(run.change_report.decision,'BLOCK');
    assert.deepEqual(run.change_report.factors.filter(f=>f.points>=80).map(f=>[f.code,f.points]),
     [['ASM_PROVISIONING',80]]);
   }
  }
  if(risk){
   assert.equal(tx.change_report.decision,'BLOCK');
   if(profile==='asm,ltm'){
    assert.equal(tx.status,'PASS');
    assert.ok(tx.change_report.factors.some(f=>f.code===risk&&f.points===80));
   }else{
    assert.equal(tx.status,'REVIEW');
    assert.ok(tx.findings.some(f=>f.code===risk));
   }
  }
  assert.equal(bound.eligible,false);
 }
 assert.equal(wafForText(change),null);
 const result=await recordedMerge(base,change,profile,target,tx);
 assert.equal(result.match,false);
 assert.equal(result.eligible,false);
 assert.notEqual(result.comparison.source,'INVALID');
 assert.notEqual(result.comparison.source,'RECORDED_VE');
 return model;
}

test('synthetic renamed WAF services predict the paired class without inheriting a recorded outcome',async()=>{
 const rows=await observations();
 const disabled=['combined-default-disable','combined-except-shop','conditional-default-disable','conditional-except-shop','global-disable'];
 const inactive=['global-inactive','combined-guard-inactive','conditional-guard-inactive'];
 // These new inverse checks are scoped to a nominal ASM inventory. Every
 // listed risk must remain a block, including on a renamed declaration.
 const additional={
  POLICY_ORDINAL:['combined-guard-tie','separate-guard-tie','conditional-guard-tie'],
  POLICY_SHADOW:['combined-guard-fallback-first','separate-guard-fallback-first','conditional-guard-fallback-first'],
  WAF_ORDER:['combined-guard-forward-first','conditional-guard-gap','conditional-guard-by-host','separate-guard-gap','separate-guard-by-host'],
  WAF_ATTACHMENT_SCOPE:['separate-default-enable','separate-guard-https','separate-guard-late-declaration','separate-guard-reverse-attachments'],
  ASM_DISABLED:['separate-default-disable','separate-except-shop'],
  ASM_ASSOCIATION:['separate-guard-inactive']
 };
 for(const prefix of ['global','combined-guard','separate-guard','conditional-guard']){
  for(const [key,suffix] of [['ASM_TRANSPARENT','transparent'],['POLICY_DRAFT','draft'],['WAF_COVERAGE','unattached'],
   ['POLICY_STRATEGY','all-match'],['POLICY_STRATEGY','best-match'],['WAF_CONFLICT','conflicting-actions']]){
   (additional[key]??=[]).push(prefix+'-'+suffix);
  }
 }
 const newRisks=new Map(Object.entries(additional).flatMap(([code,ids])=>ids.map(id=>[id,code])));
 assert.equal(newRisks.size,42);
 for(const [p,profile] of profiles.entries()){
  const passed=[],counts={};
  for(const {module,text,outcomes} of rows){
   const id=module.split('/')[1];
   const risk=disabled.includes(id)?'ASM_DISABLED':inactive.includes(id)?'ASM_ASSOCIATION':
    profile==='asm,ltm'?newRisks.get(id):null;
   const model=await synthetic(profile,rename(text),risk);
   const [,status,code]=outcomes[p];
   const expected=status==='ACCEPTED'?(model.strict==='PASS'?'MODELED_PASS':'ACCEPTANCE_POSSIBLE'):'REJECTION_RISK';
   assert.equal(model.result.prediction,expected,module);
   if(status!=='ACCEPTED')assert.equal(model.strict,'FAIL',module);
   if(/-(missing-(?:policy|attachment|pool)|no-(?:websecurity|http|filters|asm-control))$/.test(module)){
    assert.equal(status,'MCPD_REJECTED',module);
    assert.equal(model.strict,'FAIL',module);
   }
   assert.ok(model.result.action.trim());
   if(model.strict==='PASS')passed.push(module.split('/')[1]);
   if(code==='0107172c')assert.ok(model.findings.includes('WAF_MISSING_FALLBACK'),module);
   if(code==='0107172b')assert.ok(model.findings.includes('WAF_FALLBACK_ACTION'),module);
   const key=model.strict+'_'+expected;
   counts[key]=(counts[key]??0)+1;
  }
  assert.deepEqual(passed.sort(),[
   ...(profile==='asm,ltm'?[...disabled,...inactive,...newRisks.keys()]:[]),
   'combined-default-enable','combined-guard-https','combined-guard-late-declaration',
   'combined-guard-gap','combined-guard-pool-and-waf','combined-guard-by-host',
   'conditional-default-enable','conditional-guard-https','conditional-guard-late-declaration',
   'global-standard','global-https','global-late-declaration'
  ].sort());
  assert.deepEqual(counts,{PASS_MODELED_PASS:profile==='asm,ltm'?62:12,
   ...(profile==='apm,ltm'?{REVIEW_ACCEPTANCE_POSSIBLE:50}:{}),FAIL_REJECTION_RISK:118});
 }
});

test('new hosts and paths still require a fallback while unsupported WAF grammar stays unknown',async()=>{
 for(const profile of profiles)for(const [id,from,to] of [
  ['combined-standard','/shop','/other'],['conditional-standard','starts-with','unrecognized'],
  ['combined-standard','198.51.100.97','198.51.100.98'],
  ['conditional-standard','/Common/http { }','/Common/http { context all }'],
  ['separate-by-host','shop.example.invalid','other.example.invalid'],
  ['combined-guard-transparent','first-match','all-match'],
  ['separate-standard','policy-builder disabled','policy-builder enabled']
 ]){
  const original=rename(wafDraft(id,profile).text);
  const change=original.replace(from,to);
  assert.notEqual(change,original);
  const model=await synthetic(profile,change);
  if(to==='unrecognized'||to==='all-match'){
   assert.equal(model.strict,'REVIEW',id);
   assert.equal(model.result.prediction,'UNKNOWN',id);
  }else{
   assert.equal(model.strict,'FAIL',id);
   assert.equal(model.result.prediction,'REJECTION_RISK',id);
   assert.ok(model.findings.includes('WAF_MISSING_FALLBACK'),id);
  }
 }
});
