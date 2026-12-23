// Synthetic declaration boundaries only. A partial merge is deliberately
// simulated here. No assertion concerns device atomicity or traffic behavior.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {cases86} from './rc86-cases.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';

const digest=text=>createHash('sha256').update(text).digest('hex');
const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),context);
const existing='ltm virtual /Common/qa_service { destination /Common/198.51.100.20:8111 ip-protocol tcp profiles { /Common/tcp { } } }\n';
const unrelated='ltm node /Common/retained_rc88 { address 192.0.2.240 }\n';
const listener='delete ltm virtual /Common/qa_service';

async function replay(base,change,undo){
 context.result=null;
 await context.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 const r=context.result;
 assert.equal(r.native_verified,false);
 assert.equal(r.rollback_gate.required,true);
 assert.equal(r.change_report.sha256.baseline,digest(base));
 assert.equal(r.change_report.sha256.proposal,digest(change));
 return r;
}
async function rejected(base,change,undo){
 const r=await replay(base,change,undo);
 assert.equal(r.change_report.decision,'BLOCK');
 assert.equal(r.rollback_gate.verified,false);
 assert.equal(r.rollback_gate.status,'BLOCKED');
 assert.equal(r.manual_rollback.matches_baseline,false);
 assert.equal(r.status,'FAIL');
}
async function restored(base,change,undo,count){
 const r=await replay(base,change,undo);
 assert.equal(r.status,'PASS');
 assert.equal(r.rollback_gate.source,'supplied');
 assert.equal(r.rollback_gate.verified,true);
 assert.equal(r.change_report.sha256.rollback,digest(undo));
 assert.equal(r.generated_rollback.script,undo);
 assert.equal(r.manual_rollback.matches_baseline,true);
 assert.equal(r.manual_rollback.residual_objects.length,0);
 assert.equal(r.manual_rollback.steps.length,count);
 assert.equal(r.manual_rollback.steps.map(step=>'delete '+step.object).join('\n')+'\n',undo);
}

test('all 47 corrections require an inverse for the observed prefix and protect pre-existing listener state',async()=>{
 const plan=await serviceCriteria(),inputs=cases86();
 const seen=new Set();
 let partial=0,complete=0;
 for(const trial of plan.trials){
  const {text}=inputs[trial.alternativeIndex];
  assert.equal(digest(text),trial.alternativeDigest);
  assert.equal(trial.status,'REVIEW');
  assert.equal(trial.serviceVerified,false);
  assert.equal(trial.rollbackVerified,false);
  const key=trial.modules+'/'+trial.alternativeDigest;
  if(seen.has(key))continue;
  seen.add(key);
  const base='sys global-settings { hostname lab.example.invalid }\n'+
   trial.modules.split(',').map(m=>'sys provision '+m+' { level nominal }\n').join('')+unrelated;
  const drifted=base+existing;
  // Only the pinned lab fixtures place every object header at column zero.
  // A multiline iRule stays intact. Rust must independently confirm each count.
  const parts=text.split(/(?=^(?:ltm|asm) )/gm);
  assert.ok(parts.at(-1).startsWith('ltm virtual /Common/qa_service '));
  const original=await replay(base,text);
  assert.ok(await boundMergeRecovery(original,base,text));
  const full=original.generated_rollback.script;
  assert.equal(full.split('\n')[0],listener);
  let prefix='';
  for(const [i,part] of parts.entries()){
   prefix+=part;
   const n=i+1;
   const r=await replay(base,prefix);
   assert.ok(await boundMergeRecovery(r,base,prefix));
   assert.equal(r.generated_rollback.command_count,n);
   assert.equal(r.changes.length,n);
   const undo=r.generated_rollback.script;
   assert.ok(!undo.includes('/Common/retained_rc88'));
   // A stale full cleanup would delete an existing listener, even though the
   // prefix never created it. The final merge would update that same object.
   await rejected(drifted,prefix,full);
   assert.equal(await boundMergeRecovery(r,drifted,prefix),false);
   if(n<parts.length){
    partial++;
    assert.ok(!undo.includes(listener));
    await rejected(base,prefix,full);
    // Recovery of this prefix must retain a pre-existing listener as well.
    await restored(drifted,prefix,undo,n);
   }else{
    complete++;
    assert.equal(undo,full);
    const collision=await replay(drifted,prefix);
    assert.equal(collision.change_report.decision,'BLOCK');
    assert.ok(collision.findings.some(f=>f.code==='COLLECTION_MERGE'));
    assert.equal(collision.rollback_gate.verified,false);
    assert.equal(collision.generated_rollback.script,undefined);
   }
   // Reject an incomplete cleanup, then rerun the exact prefix recovery.
   const incomplete=n===1?'delete ltm node /Common/retained_rc88\n':undo.split('\n').slice(1).join('\n');
   await rejected(base,prefix,incomplete);
   await restored(base,prefix,undo,n);
  }
 }
 assert.equal(plan.trials.length,47);
 assert.equal(seen.size,22);
 assert.equal(partial,102);
 assert.equal(complete,22);
});
