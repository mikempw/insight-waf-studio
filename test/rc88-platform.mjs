// RC.47 exercised the analytics inverse only after independently confirming
// that the stanza existed and listing all three effective values. The empty
// stanza and first-use case must never inherit a field-level rollback claim.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {platform} from './rc40-platform.mjs';
import {singletons} from './rc46-platform.mjs';
import {replayBase} from './rc30-coverage.mjs';

const version='17.5.1.6';
const build='0.0.25';
const scopes=[
 ['analytics','asm,ltm','residue'],
 ['sslo','asm,ltm','residue'],
 ['sslo','asm,ltm,sslo','unchanged'],
 ['sslo','asm,avr,cgnat,ltm,pem,sslo','unchanged']
];

export async function platformFollowups(cases,inputs,worker){
 const updates=[];
 for(const [kind,modules,outcome] of scopes){
  const {text,sha256}=platform.find(entry=>entry.module===kind);
  const id=[version,build,modules,sha256].join('/');
  assert.equal(createHash('sha256').update(text).digest('hex'),sha256);
  assert.equal(inputs.get(id),text);
  const row=cases.get(id);
  assert.deepEqual([row.version,row.build,row.modules,row.status,row.verdict,row.rollback],
   [version,build,modules,'ACCEPTED','REVIEW',0]);
  assert.equal(row.reviewAction,'platform');
  assert.equal(row.platformExercise.outcome,outcome);
  assert.deepEqual(row.nativeRecovery,{method:outcome==='unchanged'?'unchanged':'transaction',objects:1});
  const base=replayBase(id);
  const [,before,,undo]=singletons.get(text.trim());
  const check=async (baseline,inverse)=>{
   worker.result=null;
   await worker.onmessage({data:{mode:inverse===undefined?1:9,strict:true,base:baseline,change:text,network:'',
    target:inverse===undefined?version:version+'\n'+inverse}});
   const r=worker.result;
   assert.equal(r.strict,true);
   assert.equal(r.target_version,version);
   assert.equal(r.native_verified,false);
   return r;
  };
  if(outcome==='unchanged'){
   // replayBase omits SSLO. Reconstruct only the recorded nominal setting.
   const original=text.trim();
   const nominal=base+original+'\n';
   const r=await check(nominal);
   assert.equal(r.status,'REVIEW');
   assert.equal(r.changes.length,1);
   assert.equal(r.changes[0].object,'sys provision sslo');
   assert.equal(r.changes[0].action,'unchanged');
   assert.equal(r.rollback_gate.status,'NO_CHANGE');
   assert.equal(r.rollback_gate.required,false);
   assert.equal(r.rollback_gate.verified,false);
   assert.equal(r.generated_rollback.script,undefined);
   assert.equal((await check(nominal,undo)).rollback_gate.verified,false);
   updates.push([row,'omissionControl',{original}]);
   continue;
  }
  const first=await check(base);
  assert.equal(first.status,'REVIEW');
  assert.equal(first.rollback_gate.verified,false);
  assert.ok(first.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
  assert.equal((await check(base,undo)).rollback_gate.verified,false);
  if(kind==='sslo')continue;
  const empty=base+'analytics global-settings { }\n';
  for(const inverse of [undefined,undo])assert.equal((await check(empty,inverse)).rollback_gate.verified,false);
  const original='analytics global-settings { '+before+' }';
  const explicit=base+original+'\n';
  const generated=await check(explicit);
  assert.equal(generated.status,'PASS');
  assert.equal(generated.generated_rollback.script,undo+'\n');
  assert.equal(generated.generated_rollback.matches_baseline,true);
  assert.equal(generated.rollback_gate.verified,true);
  const supplied=await check(explicit,undo);
  assert.equal(supplied.status,'PASS');
  assert.equal(supplied.manual_rollback.matches_baseline,true);
  assert.equal(supplied.rollback_gate.verified,true);
  updates.push([row,'effectiveControl',{original,undo}]);
 }
 for(const [row,key,result] of updates)row[key]=result;
}
