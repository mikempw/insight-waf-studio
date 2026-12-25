import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase} from '../public/rc91-tmsh.mjs';
import {fprepairVectors} from './rc91-fprepair-vectors.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {inspect,read,hash} from './rc91-transaction-replay.mjs';

const controls=fprepairVectors();
const batch=id=>controls.find(v=>v.id===id).commands;
const original=batch('standard').join('\n');
const undo=batch('cleanup').slice(4);
const keys=['missing','side','notls','nohttp','transport','overlap'];

test('standalone rollback cannot hide a bad intermediate listener by deleting or repairing it',async()=>{
 const source=read('test/rc91-fprepair-plan.json');
 assert.equal(hash(source),'3acf581a6f9030ee29fc56b3deebc6c74b0fa240fce3d676391576d81eac537c');
 const clean=await inspect(labBase,original,undo.join('\n')+'\n');
 assert.ok(clean.rollback_gate.verified);
 for(const key of keys){
  const bad=batch(key+'-reset')[4],reset=batch(key+'-reset')[5];
  for(const edits of [[bad],[bad,reset]]){
   const script=[...edits,...undo].join('\n')+'\n';
   const tx=await inspect(labBase,original,script);
   assert.notEqual(tx.status,'PASS',key);
   assert.equal(tx.change_report.decision,'BLOCK',key);
   assert.equal(tx.rollback_gate.verified,false,key);
   assert.ok(tx.findings.some(f=>f.source==='rollback'&&f.line===1),key);
  }
 }
 const valid=await inspect(labBase,original,[batch('replace')[4],...undo].join('\n')+'\n');
 assert.equal(valid.manual_rollback.matches_baseline,true);
 assert.equal(valid.rollback_gate.verified,true);
});

test('a disposable no-op cannot stand in for an accepted transaction with an inverse',async()=>{
 const receipt=checkFaststackReceipt('fprepair',JSON.parse(read('test/rc91-ve-fprepair.json')));
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 let restored=0,omissions=0;
 for(const [id,status] of receipt.reports[0]){
  const text=batch(id).join('\n');
  const tx=await inspect(labBase,text);
  if(status!=='ACCEPTED'){
   assert.notEqual(tx.status,'PASS',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   continue;
  }
  if(id.endsWith('cleanup')){
   assert.equal(tx.changes.length,0,id);
   assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(tx.change_report.decision,'NO_CHANGE',id);
   continue;
  }
  assert.equal(tx.changes.length,4,id);
  const recovered=await inspect(labBase,text,undo.join('\n')+'\n');
  assert.ok(recovered.manual_rollback.matches_baseline,id);
  assert.ok(recovered.rollback_gate.verified,id);
  restored++;
  for(let i=0;i<undo.length;i++){
   const r=await inspect(labBase,text,undo.toSpliced(i,1).join('\n')+'\n');
   assert.equal(r.rollback_gate.verified,false,id);
   assert.equal(r.manual_rollback.matches_baseline,false,id);
   omissions++;
  }
 }
 assert.deepEqual([restored,omissions],[15,60]);
});
