import assert from 'node:assert/strict';
import test from 'node:test';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {readObservation} from '../scripts/rc91-matrix.mjs';
import {selectCases} from './ve-corpus.mjs';

// These paired observations verify declarations only. The second column adds
// ASM to the APM inventory for proposed changes that also require a WAF.
const cases={
 firewall:[[4,5,11,12,13,29,37,38,44,45,51,52,53,69,81,82,88,89,90,106,114,115],
           [77,78,83,84,85,92,93,94,96,99,100,101,103,104]],
 filter:[[0,17,34],[]],
 fireports:[[8,11,12,32,35,36,56,59,60,80,83,84],[72,73,74,75,76,77,78,79,85]],
 firefix:[[2,3,11,18,19,27,34,35,43,50,51,59],[48,49,54,55,56,57,61,62,63]],
 aclmerge:[[7,9,10,11,12,14,15,16],[]]
};

function confirmBlock(report,context){
 assert.equal(report.status,'PASS',context);
 assert.equal(report.rollback_gate.verified,true,context);
 assert.equal(report.native_verified,false,context);
 assert.ok(!report.applied,context);
 assert.equal(report.change_report.decision,'BLOCK',context);
 assert.ok(report.change_report.factors.some(f=>f.code==='AFM_ATTACHMENT_REVIEW'&&f.points===80),context);
}

test('all supplemental AFM service inverses preserve the original holds and the independent traffic block',async()=>{
 const {inspect}=editInspector(false,'merge');
 let restored=0;
 for(const [part,[both,additional]] of Object.entries(cases)){
  const {reports}=await readObservation(part);
  const rows=selectCases('rc88-full-asm-'+part);
  for(const original of ['asm,ltm','apm,ltm']){
   const scope=original==='asm,ltm'?both:both.concat(additional);
   assert.equal(new Set(scope).size,scope.length);
   for(const index of scope){
    const {text,module}=rows[index];
    const context=[original,part,index,module].join(' ');
    assert.equal(reports.length,2);
    for(const results of reports)assert.deepEqual(results[index],[0,'ACCEPTED'],context);
    const base=modeledBaseline(original);
    const prior=await inspect(base,text);
    assert.equal(prior.status,'REVIEW',context);
    assert.equal(prior.rollback_gate.verified,false,context);
    const waf=/^asm policy /m.test(text);
    const inventory=modeledBaseline('afm,'+original+(waf&&original==='apm,ltm'?',asm':''));
    const generated=await inspect(inventory,text);
    confirmBlock(generated,context);
    const undo=generated.generated_rollback.script.trimEnd();
    const steps=undo.split('\n');
    assert.deepEqual(steps.toSorted(),text.trimEnd().split('\n').map(s=>'delete '+s.split(' {')[0]).sort(),context);
    const supplied=await inspect(inventory,text,undo);
    confirmBlock(supplied,context);
    assert.equal(supplied.manual_rollback.matches_baseline,true,context);
    const unprovisioned=await inspect(base,text,undo);
    assert.equal(unprovisioned.rollback_gate.verified,false,context);
    for(const [i,step] of steps.entries()){
     if(!step.startsWith('delete security firewall '))continue;
     const rest=steps.filter((_,j)=>i!==j);
     const partial=await inspect(inventory,text,rest.join('\n'));
     assert.equal(partial.rollback_gate.verified,false,context);
     assert.equal(partial.manual_rollback.matches_baseline,false,context);
     const premature=await inspect(inventory,text,[step,...rest].join('\n'));
     assert.equal(premature.rollback_gate.verified,false,context);
     assert.ok(premature.findings.some(f=>f.code==='AFM_DELETE_ORDER'),context);
    }
    restored++;
   }
  }
 }
 assert.equal(restored,146);
});
