import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {readObservation,profiles,comparePart} from '../scripts/rc91-matrix.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {aclmergeCases} from './rc91-aclmerge-cases.mjs';
const target='17.5.1.6';
const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.tx=structuredClone(v)};
 runInNewContext(read('../public/'+name),ctx);
 return async data=>{
  ctx.tx=null;
  await ctx.onmessage({data});
  assert.ok(ctx.tx&&!ctx.tx.error,ctx.tx?.error);
  return ctx.tx;
 };
}
const verify=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');

test('literal sources preserve the pre-test misses and both paired validation results',async()=>{
 const plan=read('./rc91-aclmerge-plan.json');
 assert.equal(sha(plan),'860369b3aa5660657ff3483d484ce00190ce5f9e6f456cb4c50bd573faaed974');
 const [initial]=JSON.parse(plan).results;
 const receipt=await readObservation('aclmerge');
 assert.equal(initial.inputs,receipt.inputs);
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 for(const row of initial.rows)assert.equal(row.forecast,'RRA???R?R????R???');
 const score=comparePart(initial,receipt);
 assert.equal(score.unknown.length,22);
 assert.deepEqual(score.counts,{ACCEPTED:24,MCPD_REJECTED:6,SYNTAX_REJECTED:4});
 assert.deepEqual(score.disagreements,[]);
 for(const [j,profile] of profiles.entries()){
  const base=modeledBaseline(profile);
  for(const {text,index} of aclmergeCases()){
   const [,native]=receipt.reports[j][index];
   for(const change of [text,text.replaceAll('/Common/qa_','/Common/alternate_')]){
    const tx=await verify({base,change,target,strict:true,mode:1,network:''});
    const model=await predict({base,change,target});
    const report=await recordedMerge(base,change,profile,target,tx);
    const refused=native==='MCPD_REJECTED'||native==='SYNTAX_REJECTED';
    assert.equal(tx.status,refused?'FAIL':'REVIEW');
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(report.match,change===text);
    if(report.match)assert.equal(report.record.native,native);
    assert.equal(report.eligible,false);
    const binding=bindForward(tx,model);
    if(refused){
     assert.equal(binding,null);
     assert.equal(model.strict,'FAIL');
     assert.equal(model.result.prediction,'REJECTION_RISK');
     assert.equal(model.result.code,'STRICT_FAILURE');
     assert.equal(report.blocked,true);
     const code=native==='SYNTAX_REJECTED'?'AFM_LIST_FORMAT':
      {'01070712':'AFM_POLICY_REFERENCE','01020036':'AFM_RULE_LIST_REFERENCE'}[receipt.reports[j][index][2]];
     assert.deepEqual(tx.findings.filter(f=>f.level==='FAIL').map(f=>f.code),[code,'ROLLBACK_REQUIRED']);
     continue;
    }
    assert.equal(binding.blocked,true);
    assert.equal(native,'ACCEPTED');
    assert.equal(binding.prediction,'ACCEPTANCE_POSSIBLE',change);
   }
  }
 }
});

test('detached literal cleanup on a synthetic AFM inventory never transfers the two original VE receipts',async()=>{
 const receipt=await readObservation('aclmerge');
 const cases=aclmergeCases();
 let restored=0;
 for(const profile of profiles){
  const synthetic='afm,'+profile,base=modeledBaseline(synthetic);
  const inspect=(change,undo)=>verify({base,change,target:undo?target+'\n'+undo:target,strict:true,mode:undo?9:1,network:''});
  for(const {index,module,text} of cases.slice(3,6)){
   assert.equal(module,['aclmerge/literal-rule','aclmerge/literal-policy','aclmerge/literal-linked'][index-3]);
   for(const rows of receipt.reports)assert.deepEqual(rows[index],[0,'ACCEPTED']);
   const generated=await inspect(text);
   const report=await recordedMerge(base,text,synthetic,target,generated);
   assert.equal(report.match,false);
   assert.equal(report.eligible,false);
   const steps=text.trimEnd().split('\n').reverse().map(line=>'delete '+line.split(' {')[0]);
   assert.deepEqual(generated.generated_rollback.script.trimEnd().split('\n'),steps);
   const supplied=await inspect(text,steps.join('\n'));
   assert.equal(supplied.manual_rollback.matches_baseline,true);
   for(const tx of [generated,supplied]){
    assert.equal(tx.status,'PASS',module);
    assert.equal(tx.native_verified,false);
    assert.equal(tx.rollback_gate.verified,true);
    assert.equal(tx.change_report.decision,'BLOCK');
    assert.ok(tx.change_report.factors.some(f=>f.code==='AFM_DETACHED'&&f.points===80));
    assert.equal(tx.dependency_map.virtual_count,0);
   }
   const original=await verify({base:modeledBaseline(profile),change:text,mode:9,target:target+'\n'+steps.join('\n'),strict:true,network:''});
   assert.equal(original.status,'REVIEW');
   assert.equal(original.rollback_gate.verified,false);
   assert.ok(original.findings.some(f=>f.code==='OPAQUE'));
   for(const [i,line] of steps.entries()){
    const short=steps.with(i,line.replace('/Common/','')).join('\n');
    const invalid=await inspect(text,short);
    assert.equal(invalid.status,'FAIL');
    assert.equal(invalid.rollback_gate.verified,false);
    if(steps.length===2){
     const partial=await inspect(text,line);
     assert.equal(partial.status,'FAIL');
     assert.equal(partial.rollback_gate.verified,false);
    }
   }
   if(steps.length===2){
    const early=await inspect(text,steps.toReversed().join('\n'));
    assert.ok(early.findings.some(f=>f.code==='AFM_DELETE_ORDER'));
    assert.equal(early.rollback_gate.verified,false);
   }
   restored++;
  }
  const linked=cases[5].text;
  for(const change of [cases[6].text,
   linked.replace('qa_filter','qa_allow'),
   linked.replace('qa_guard','qa_rules'),
   linked.replace('action accept','action reject'),
   linked.replace('192.0.2.17','192.0.2.17/24'),
   linked.replace('source {','log yes source {')
  ]){
   assert.notEqual(change,linked);
   const tx=await inspect(change);
   assert.notEqual(tx.status,'PASS');
   assert.equal(tx.rollback_gate.verified,false);
  }
 }
 assert.equal(restored,6);
});

test('literal-source predictions exclude unmeasured sources, actions, profiles and duplicate names',async()=>{
 const {text}=aclmergeCases().find(r=>r.module==='aclmerge/literal-staged');
 for(const profile of profiles)for(const change of [
  text.replace('192.0.2.17','192.0.2.17/24'),text.replace('action accept','action reject'),
  text.replace('context all','context serverside'),text.replaceAll('/Common/qa_guard','/Common/qa_rules'),
  text.replace('source {','log yes source {')
 ]){
  assert.notEqual(change,text);
  const model=await predict({base:modeledBaseline(profile),change,target});
  assert.ok(['UNKNOWN','REJECTION_RISK'].includes(model.result.prediction),change);
  assert.equal(model.eligible,false);
 }
});
