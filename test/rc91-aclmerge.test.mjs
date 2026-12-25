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
