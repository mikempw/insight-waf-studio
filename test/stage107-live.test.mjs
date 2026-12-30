import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import previous from '../evidence/stage-106-controls.json' with {type:'json'};
import {stageScope,stageVectors} from './stage106-cases.mjs';

test('both original VEs repeated all fixed controls and discarded every validation transaction',()=>{
 const raw=readFileSync(new URL('../evidence/stage-107-controls.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),'79138190e31a811c7eae2e522578348fff976c360669a85246e2170a1bf06488');
 const record=JSON.parse(raw);
 assert.equal(record.version,'1.07');
 assert.equal(record.source,'eab7cd54daf713fc977bb0da6c07cbb02e84532b');
 assert.equal(record.scope,stageScope());
 assert.equal(record.scope,previous.scope);
 assert.notEqual(record.grant,previous.grant);
 assert.notEqual(record.trial,previous.trial);
 assert.equal(record.managementRestored,true);
 assert.equal(record.baselineMatched,true);
 const expected=structuredClone(previous.results);
 for(const row of expected){
  assert.deepEqual(row.checks.map(c=>c.id),stageVectors().map(([id])=>id));
  for(const id of ['irule-quoted','template']){
   const control=row.checks.find(c=>c.id===id);
   assert.deepEqual(control,{id,forward:'INCONCLUSIVE',combined:'SKIPPED'});
   control.forward='SUBMIT_FAILURE';
  }
 }
 assert.deepEqual(record.results,expected);
});
