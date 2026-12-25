import test from 'node:test';
import assert from 'node:assert/strict';
import {auditPorts} from '../scripts/rc91-fireports-audit.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {readObservation} from '../scripts/rc91-matrix.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

test('Paired firewall files keep strict review independent of port matching and structural undo',async()=>{
 assert.deepEqual(await auditPorts(),{
  fireports:{counts:{ACCEPTED:96,SYNTAX_REJECTED:88,MCPD_REJECTED:8},priorDisagreements:0,priorUnknown:192,
   structural:96,omissions:440,premature:104,flows:432,unresolved:128,drops:144},
  firefix:{counts:{ACCEPTED:96,SYNTAX_REJECTED:32},priorDisagreements:0,priorUnknown:124,
   structural:96,omissions:432,premature:96,flows:400,unresolved:112,drops:92}
 });
});


test('literal AFM port inverses retain traffic blocks for ambiguous selectors on a separate nominal inventory',async()=>{
 const {inspect}=editInspector(false,'merge');
 const lab=modeledBaseline('afm,asm,ltm');
 const supported={
  fireports:['exact','source-miss','destination-miss','range','range-low','range-high','range-miss','multiple','linked'],
  firefix:['range-destination','single-range','range-source','minimum','maximum','all-ports','no-source-port','other-mode','other-mode-miss']
 };
 const hazards={fireports:['reverse','service','first-drop'],firefix:['duplicate','overlap','reverse-source']};
 let restored=0,omitted=0,premature=0;
 for(const [part,forms] of Object.entries(supported)){
  const {reports}=await readObservation(part);
  for(const {index,module,text} of selectCases('rc88-full-asm-'+part)){
   const key=module.split('/')[1].split('-').slice(1).join('-');
   const tx=await inspect(lab,text);
   assert.equal(tx.native_verified,false,module);
   const hazard=hazards[part].includes(key);
   assert.equal(tx.rollback_gate.verified,forms.includes(key)||hazard,module);
   if(!forms.includes(key)&&!hazard){
    assert.notEqual(tx.status,'PASS',module);
    continue;
   }
   // The receipts establish declaration acceptance only. Both observed VEs
   // lacked AFM and their original rollback gates are tested separately.
   for(const rows of reports)assert.deepEqual(rows[index],[0,'ACCEPTED'],module);
   assert.equal(tx.status,'PASS',module);
   assert.equal(tx.change_report.factors.some(f=>f.code==='AFM_ATTACHMENT_REVIEW'&&f.points===80),hazard,module);
   if(hazard)assert.equal(tx.change_report.decision,'BLOCK',module);
   const undo=tx.generated_rollback.script.trimEnd();
   const steps=undo.split('\n');
   assert.deepEqual(steps.toSorted(),text.trimEnd().split('\n').map(s=>'delete '+s.split(' {')[0]).sort());
   const full=await inspect(lab,text,undo);
   assert.equal(full.rollback_gate.verified,true,module);
   assert.equal(full.manual_rollback.matches_baseline,true,module);
   restored++;
   for(const [i,step] of steps.entries()){
    const rest=steps.filter((_,j)=>i!==j);
    const partial=await inspect(lab,text,rest.join('\n'));
    assert.equal(partial.rollback_gate.verified,false,module);
    assert.equal(partial.manual_rollback.matches_baseline,false,module);
    omitted++;
    if(!step.startsWith('delete security firewall '))continue;
    const early=await inspect(lab,text,[step,...rest].join('\n'));
    assert.equal(early.rollback_gate.verified,false,module);
    assert.ok(early.findings.some(f=>f.code==='AFM_DELETE_ORDER'),module);
    premature++;
   }
  }
 }
 assert.deepEqual({restored,omitted,premature},{restored:96,omitted:436,premature:100});
});
