import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {comparePart,readObservation,predict,profiles} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {availabilityEdit} from '../public/rc91-availability-vectors.mjs';
const pins={
 adminflags:'6f8839a20bc288c032089dff5bde263417f67af23b3e8f37ca5302f106939c43',
 statuswords:'9a3047b262ebefc0df39bcc9fda0962e9a45f492d028f440ddda27bf4ac2209e'
};
export async function auditFlags(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(Object.keys(pins),native);
 const results={};
 for(const plan of current.results){
  const {part}=plan;
  const raw=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(raw).digest('hex'),pins[part]);
  const record=await readObservation(part);
  const original=comparePart(JSON.parse(raw).results[0],record);
  const score=comparePart(plan,record);
  assert.deepEqual(record.reports[0],record.reports[1]);
  assert.deepEqual([score.unknown,score.disagreements,score.strictConflicts],[[],[],[]]);
  const result=results[part]={counts:score.counts,priorDisagreements:original.disagreements.length,
   priorUnknown:original.unknown.length,restored:0,runtimeBlocks:0,omissions:0,noCandidates:0};
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,module,text} of selectCases('rc88-full-asm-'+part)){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&!ref.eligible,module);
    const [,status]=record.reports[p][index];
    assert.equal(ref.record.native,status,module);
    if(status!=='ACCEPTED'){
     assert.ok(ref.blocked&&tx.status!=='PASS'&&!tx.rollback_gate.verified,module);
     continue;
    }
    assert.equal(tx.status,'PASS',module);
    assert.equal(tx.rollback_gate.verified,true,module);
    assert.equal(tx.native_verified,false,module);
    // Only the file and its creation-only inverse are known. Health and
    // session state need separate confirmation even after exact rollback.
    const runtime=/ (?:session monitor-(?:enabled|disabled)|state (?:disabled|checking|unchecked|up|down)) /.test(text);
    assert.equal(tx.change_report.factors.some(f=>f.code==='RUNTIME_STATUS'),runtime,module);
    if(runtime){
     assert.equal(tx.change_report.decision,'BLOCK',module);
     result.runtimeBlocks++;
    }
    const undo=tx.generated_rollback.script.trimEnd();
    assert.ok(undo,module);
    const lines=undo.split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort());
    const restored=await inspect(base,text,undo);
    assert.equal(restored.manual_rollback.matches_baseline,true,module);
    assert.equal(restored.rollback_gate.verified,true,module);
    if(runtime)assert.equal(restored.change_report.decision,'BLOCK',module);
    result.restored++;
    for(const [i] of lines.entries()){
     const partial=await inspect(base,text,lines.filter((_,j)=>i!==j).join('\n'));
     assert.equal(partial.rollback_gate.verified,false,module);
     assert.notEqual(partial.manual_rollback.matches_baseline,true,module);
     result.omissions++;
    }
    if(part!=='adminflags')continue;
    const id=module.split('/')[1],family=id.split('-')[0];
    const {vlan,...request}=availabilityEdit(family+'-member-disable').request;
    const traced=await inspect(base,text,undefined,JSON.stringify(request));
    if(/-(all-down|mixed)$/.test(id)){
     assert.equal(traced.flow.after.outcome,'NO_CANDIDATES',id);
     assert.equal(traced.status,'REVIEW',id);
     result.noCandidates++;
    }
    if(/-(parent|child)$/.test(id)){
     assert.deepEqual(traced.flow.after.priority.active_members,['/Common/edge91_b:8443'],id);
     assert.equal(traced.flow.after.availability.members[0].disabled_by,id.endsWith('parent')?'NODE':'MEMBER',id);
    }
    if(id.endsWith('-invalid-state')){
     assert.equal(traced.flow.after.availability.status,'UNRESOLVED',id);
     assert.equal(traced.forward_status,'PASS',id);
     assert.equal(traced.status,'REVIEW',id);
     assert.equal(traced.rollback_gate.verified,false,id);
     assert.equal(traced.change_report.decision,'BLOCK',id);
     assert.equal(traced.flow.after.availability.health_verified,false,id);
    }
   }
  }
 }
 return results;
}
if(import.meta.main)console.log(await auditFlags(process.argv.includes('--native')));
