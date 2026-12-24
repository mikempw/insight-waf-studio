import test from 'node:test';
import assert from 'node:assert/strict';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {selectionCases} from './rc91-selection.mjs';
import {selectionDraft} from '../public/rc91-selection-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';

test('each tested listener rejection has an exact, separate comparison on both lab profiles',async()=>{
 const {reports}=await readObservation('selection');
 assert.deepEqual(reports[0],reports[1]);
 for(const modules of profiles){
  for(const {index,module,text} of selectionCases()){
   const id=module.split('/')[1];
   const draft=selectionDraft(id,modules);
   assert.equal(draft.text,text);
   assert.ok(!draft.deploymentEnabled&&draft.a&&draft.b&&draft.label);
   const pair=await serviceComparison(draft.base,text,modules);
   if(reports[0][index][1]==='ACCEPTED'){
    assert.equal(pair,null);
    continue;
   }
   assert.ok(pair&&!pair.deploymentEnabled&&!pair.eligible&&!pair.rollbackVerified,id);
   assert.equal(await serviceComparison(draft.base,text+'\n',modules),null);
   assert.equal(await serviceComparison(draft.base+'\n',text,modules),null);
  }
 }
 assert.throws(()=>selectionDraft('same','__proto__'));
 assert.throws(()=>selectionDraft('invalid',profiles[0]));
});

test('listener forecast replay preserves original errors, strict rollback holds and omission controls',async()=>{
 const r=await serviceAudit(false,['selection']);
 assert.deepEqual(r.comparisons.selection,{counts:{MCPD_REJECTED:52,SYNTAX_REJECTED:2,ACCEPTED:146},
  priorFalsePass:2,priorDisagreements:2,priorUnknown:54});
 assert.deepEqual([r.accepted,r.rejected,r.verified,r.negativeControls],[146,54,104,800]);
 assert.equal(Object.keys(r.corrections).length,27);
 assert.ok(Object.values(r.corrections).every(n=>n===2));
 assert.deepEqual(r.rehearsals.counts,{STRUCTURAL_ONLY:42});
 assert.equal(r.rehearsals.structural,42);
 for(const flag of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(r[flag],false);
});
