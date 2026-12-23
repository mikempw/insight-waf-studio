import assert from 'node:assert/strict';
import {replayBase} from './rc30-coverage.mjs';

// Only pinned operational and WAF lab examples have a field-level repair.
// Never publish a device export or the contents of a credential template.
export async function reviewActions(cases,inputs,worker){
 const refs=new Map();
 for(const [id,item] of cases)for(const [,ref] of item.sources){
  assert.ok(!refs.has(ref));
  refs.set(ref,id);
 }
 for(const [id,item] of cases){
  if(item.status!=='ACCEPTED'||item.verdict!=='REVIEW')continue;
  assert.equal(item.rollback,0);
  if(item.correction){
   const targetId=refs.get(item.correction.reference);
   const target=cases.get(targetId);
   assert.ok(target&&target!==item);
   for(const key of ['modules','version','build'])assert.equal(item[key],target[key]);
   assert.equal(target.status,'ACCEPTED');
   assert.equal(target.verdict,'PASS');
   assert.equal(target.rollback,1);
   const change=inputs.get(targetId);
   assert.ok(change&&!/password|private-key|@EPHEMERAL@/i.test(change));
   const original=inputs.get(id).trim().split(/\s+/);
   const corrected=change.trim().split(/\s+/);
   const index=original.findIndex((token,i)=>token!==corrected[i]);
   const extra=corrected.length-original.length;
   assert.equal(extra,item.findings.includes('ASM_DISABLED')?2:0);
   assert.ok(index>0&&original.every((token,i)=>i===index||token===corrected[i>index?i+extra:i]));
   const segment=words=>words.slice(Math.max(0,index-2),index+2+words.length-original.length).join(' ');
   const base=replayBase(targetId);
   worker.result=null;
   await worker.onmessage({data:{mode:1,strict:true,base,network:'',target:item.version,change}});
   const result=worker.result;
   assert.equal(result.status,'PASS');
   assert.equal(result.native_verified,false);
   assert.equal(result.generated_rollback.matches_baseline,true);
   assert.equal(result.rollback_gate.verified,true);
   const undo=result.generated_rollback.script;
   assert.ok(undo.trim());
   worker.result=null;
   await worker.onmessage({data:{mode:9,strict:true,base,network:'',target:item.version+'\n'+undo,change}});
   assert.equal(worker.result.manual_rollback.matches_baseline,true);
   assert.equal(worker.result.rollback_gate.verified,true);
   assert.equal(worker.result.native_verified,false);
   Object.assign(item.correction,{before:segment(original),after:segment(corrected),undo});
   item.reviewAction='alternative';
  }else if(item.hiddenNamespace)item.reviewAction='visibility';
  else if(item.platformExercise)item.reviewAction='platform';
  else if(item.sources.every(s=>s[0]==='VCMP'))item.reviewAction='hardware';
  else {
   assert.match(inputs.get(id),/^apm aaa ldap .*admin-encrypted-password @EPHEMERAL@ /);
   item.reviewAction='credentials';
  }
 }
}
