import assert from 'node:assert/strict';
import {singletons} from './rc46-platform.mjs';
import filter from './rc46-filter.json' with {type:'json'};
import hidden from './rc46-hidden.json' with {type:'json'};
import observations from './rc46-recovery.json' with {type:'json'};

export function attachRecovery(cases,inputs,rows=observations,missing=rows===observations?hidden:[]){
 const seen=new Set();
 for(const [id,method,objects] of rows){
  assert.ok(!seen.has(id),'Duplicate recovery observation');
  seen.add(id);
  const item=cases.get(id);
  assert.ok(item&&inputs.has(id),'Unknown recovery fixture or mismatched build, provisioning or digest');
  assert.equal(item.version,'17.5.1.6');
  assert.equal(item.build,'0.0.25');
  assert.equal(item.status,'ACCEPTED');
  if(item.verdict==='PASS'){
   assert.equal(method,'live','A modeled promotion requires a recorded live recovery');
   assert.equal(item.rollback,1);
  }else{
   assert.equal(item.verdict,'REVIEW');
   assert.equal(item.rollback,0);
  }
  assert.equal(item.checkpoint?.prefixes,objects);
  assert.ok(Number.isSafeInteger(objects)&&objects>0);
  const singleton=singletons.has(inputs.get(id).trim());
  const alreadySet=inputs.get(id).trim()==='sys provision sslo { level nominal }'&&item.modules.split(',').includes('sslo');
  const unlicensed=inputs.get(id).trim()==='sys url-db download-schedule urldb { status false }'&&item.modules==='asm,ltm,urldb';
  assert.equal(method,unlicensed?'verify-only':alreadySet?'unchanged':singleton?'transaction':'live');
  item.nativeRecovery={method,objects};
 }
 for(const [id,kind] of missing){
  assert.ok(!seen.has(id));
  seen.add(id);
  const item=cases.get(id);
  assert.ok(item?.modules==='asm,ltm'||item?.modules==='asm,ltm,swg'&&kind==='apm url-filter');
  assert.equal(item?.status,'ACCEPTED');
  assert.equal(item?.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.ok(item.checkpoint&&inputs.get(id).split('\n').some(line=>line.startsWith(kind+' /Common/')));
  item.hiddenNamespace=kind;
  item.guidance.push('Blocked on this target. Verify-merge accepted the declaration but the VE could not list '+kind+
   '. An unreadable object may persist and become visible later. Check provisioning before applying anything.');
 }
 // A different provisioning context can explain how to correct a hold,
 // but must never inherit the recovery badge.
 for(const [id,item] of cases){
  if(item.nativeRecovery||!item.checkpoint||item.verdict!=='REVIEW')continue;
  const alternative=rows.find(([key,method])=>method==='live'&&key!==id&&inputs.get(key)===inputs.get(id));
  if(!alternative){
   if(item.hiddenNamespace==='apm url-filter'){
    const [[other,n]]=filter;
    assert.equal(other,[item.version,item.build,'apm,asm,ltm,swg',id.split('/')[3]].join('/'));
    assert.equal(n,item.checkpoint.prefixes);
    item.recoveryControl={reference:'RC.46 URL filter',modules:'apm,asm,ltm,swg',externalObjects:n};
    item.guidance.push('The identical URL filter completed live recovery with APM, ASM, LTM and SWG provisioned. SWG alone did not expose the APM object family.');
   }
   continue;
  }
  const target=cases.get(alternative[0]);
  if(item.hiddenNamespace)item.recoveryControl={reference:target.sources[0][1],modules:target.modules};
  item.guidance.push('The same input has live recovery'+
   ' evidence with '+target.modules+' provisioned. Inspect '+target.sources[0][1]+
   '. Validate on a correctly provisioned target before relying on recovery.');
 }
}
