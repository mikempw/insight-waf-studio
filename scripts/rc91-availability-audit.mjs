// Separate change acceptance, configuration restoration and modeled eligibility.
// No runtime state or persistence records are available in this comparison.
import assert from 'node:assert/strict';
import {availabilityEdit,availabilityVectors} from '../public/rc91-availability-vectors.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

export async function availabilityAudit(native=false){
 const {inspect}=editInspector(native);
 const a='/Common/qa_backend_a:8443',b='/Common/qa_backend_b:8443';
 const totals={edits:0,incorrectUndo:0,noCandidates:0,shifted:0,omissions:0};
 for(const {id,commands} of availabilityVectors()){
  // These are the well-formed user settings, including intentionally bad undo.
  if(/-(setup|monitor|runtime|invalid-state|invalid-session|wrong-port|missing-node)$/.test(id))continue;
  const {base,change,request,rollback}=availabilityEdit(id);
  const wrong=id.endsWith('-wrong'),empty=/-(both-disabled|both-down|mixed)$/.test(id);
  const config=await inspect(base,change);
  assert.equal(config.status,'PASS',id);
  const generated=config.generated_rollback;
  assert.ok(generated.matches_baseline&&!generated.native_verified,id);
  if(id.endsWith('-inverse'))assert.equal(rollback,generated.script,id);
  assert.equal(change,commands.slice(8,rollback?-1:undefined).join('\n'),id);
  const tx=await inspect(base,change,rollback??generated.script,JSON.stringify(request));
  const {before,after,rollback:restored}=tx.flow;
  assert.equal(tx.status,wrong?'FAIL':empty?'REVIEW':'PASS',id);
  assert.equal(tx.rollback_gate.verified,!wrong,id);
  assert.equal(restored.matches_modeled_path,!wrong,id);
  assert.deepEqual(before.priority.active_members,[a],id);
  assert.deepEqual(after.priority.active_members,empty?[]:[b],id);
  assert.equal(after.outcome,empty?'NO_CANDIDATES':'POOL',id);
  assert.equal(after.availability.status,'CONFIGURED',id);
  assert.equal(after.availability.traffic_verified,false);
  assert.equal(after.availability.health_verified,false);
  assert.deepEqual(after.availability.members.map(m=>m.candidate),[false,!empty]);
  const owner=/-(node-|parent$|mixed$|both-down$)/.test(id)?'NODE':'MEMBER';
  assert.equal(after.availability.members[0].disabled_by,owner,id);
  if(wrong){
   assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),id);
   assert.deepEqual(restored.trace.priority.active_members,[b]);
   totals.incorrectUndo++;
  }else{
   assert.deepEqual(restored.trace.availability,before.availability,id);
   if(empty)totals.noCandidates++;else totals.shifted++;
  }
  const lines=generated.script.trim().split('\n');
  if(lines.length>1)for(let i=0;i<lines.length;i++){
   const partial=lines.filter((_,j)=>i!==j).join('\n')+'\n';
   const omitted=await inspect(base,change,partial);
   assert.equal(omitted.rollback_gate.verified,false,id);
   totals.omissions++;
  }
  totals.edits++;
 }
 return totals;
}
if(import.meta.main)console.log(await availabilityAudit(process.argv.includes('--native')));
