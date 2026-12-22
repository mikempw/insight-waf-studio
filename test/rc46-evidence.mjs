import assert from 'node:assert/strict';
import {singletons} from './rc46-platform.mjs';
import observations from './rc46-recovery.json' with {type:'json'};

export function attachRecovery(cases,inputs,rows=observations){
 const seen=new Set();
 for(const [id,method,objects] of rows){
  assert.ok(!seen.has(id),'Duplicate recovery observation');
  seen.add(id);
  const item=cases.get(id);
  assert.ok(item&&inputs.has(id),'Unknown recovery fixture or mismatched build, provisioning or digest');
  assert.equal(item.version,'17.5.1.6');
  assert.equal(item.build,'0.0.25');
  assert.equal(item.status,'ACCEPTED');
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.equal(item.checkpoint?.prefixes,objects);
  assert.ok(Number.isSafeInteger(objects)&&objects>0);
  const singleton=singletons.has(inputs.get(id).trim());
  assert.equal(method,singleton?'transaction':'live');
  item.nativeRecovery={method,objects};
 }
 // A different provisioning context can explain how to correct a hold,
 // but must never inherit the recovery badge.
 for(const [id,item] of cases){
  if(item.nativeRecovery||!item.checkpoint||item.verdict!=='REVIEW')continue;
  const alternative=rows.find(([key])=>key!==id&&inputs.get(key)===inputs.get(id));
  if(!alternative)continue;
  const target=cases.get(alternative[0]);
  item.guidance.push('The same input has '+(alternative[1]==='live'?'live recovery':'validate-and-discard')+
   ' evidence with '+target.modules+' provisioned. Inspect '+target.sources[0][1]+
   '. This provisioning still needs its own recovery test.');
 }
}
