import test from 'node:test';
import assert from 'node:assert/strict';
import {fpmodifyVectors} from './rc91-fpmodify-vectors.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {inspect,read} from './rc91-transaction-replay.mjs';

const rows=fpmodifyVectors();
const batch=id=>rows.find(row=>row.id===id).commands;
const undo=batch('all-teardown').slice(-3);
const original=batch('start').join('\n');

test('a replacement and a subsequent pool edit preserve the original HTTP syntax distinction',async()=>{
 const {reports}=checkFaststackReceipt('fpmodify',JSON.parse(read('test/rc91-ve-fpmodify.json')));
 assert.deepEqual(reports[0],reports[1]);
 let restored=0,missing=0;
 for(const [id,status] of reports[0]){
  const text=batch(id).join('\n');
  const tx=await inspect(labBase,text);
  if(status!=='ACCEPTED'){
   assert.equal(tx.status,'FAIL',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   const fixed=text.replace('/Common/http /Common/clientssl','/Common/http { context all } /Common/clientssl');
   assert.notEqual(fixed,text);
   const control=rows.find(r=>r.commands.join('\n')===fixed);
   assert.ok(control,id);
   for(const report of reports)
    assert.deepEqual(report.find(r=>r[0]===control.id),[control.id,'ACCEPTED',null]);
   const correction=await inspect(labBase,fixed);
   assert.equal(correction.status,'PASS',id);
   continue;
  }
  if(id.endsWith('-teardown')){
   assert.equal(tx.change_report.decision,'NO_CHANGE',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   continue;
  }
  const result=await inspect(labBase,text,undo.join('\n')+'\n');
  assert.equal(result.manual_rollback.matches_baseline,true,id);
  assert.equal(result.rollback_gate.verified,true,id);
  restored++;
  for(let i=0;i<3;++i){
   const omitted=await inspect(labBase,text,undo.toSpliced(i,1).join('\n')+'\n');
   assert.equal(omitted.manual_rollback.matches_baseline,false,id);
   assert.equal(omitted.rollback_gate.verified,false,id);
   missing++;
  }
 }
 assert.deepEqual([restored,missing],[19,57]);
});

test('a standalone profile replacement cannot rely on a later reset or delete',async()=>{
 for(const form of ['all','empty','bare']){
  const bad=batch(form+'-bad')[3],reset=batch('same')[3];
  for(const prefix of [[bad],[bad,reset]]){
   const r=await inspect(labBase,original,[...prefix,...undo].join('\n')+'\n');
   assert.equal(r.rollback_gate.verified,false,form);
   assert.ok(r.findings.some(f=>f.code==='TLS_TRANSPORT_CONTEXT'&&f.phase==='rollback'&&f.line===1));
  }
  const corrected=bad.replace('/Common/http /Common/clientssl','/Common/http { context all } /Common/clientssl');
  const r=await inspect(labBase,original,[corrected,...undo].join('\n')+'\n');
  assert.equal(r.rollback_gate.verified,true);
  assert.equal(r.manual_rollback.matches_baseline,true);
 }
});
