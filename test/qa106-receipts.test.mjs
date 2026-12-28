import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {validate106} from './qa106-check.mjs';
const records=new Set();
function evidence(name,stage,digest){
 const data=readFileSync(new URL('../evidence/studio-106-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(data).digest('hex'),digest);
 const report=JSON.parse(data);
 assert.equal(report.version,'1.06');
 assert.equal(report.stage,stage);
 assert.match(report.source,/^[a-f0-9]{40}$/);
 let previous=0;
 return report.trials.map(({grant,trial,started,finished,managementRestored,baselineMatched,result})=>{
  assert.match(trial,/^[a-f0-9]{64}$/);
  assert.match(grant,/^[a-f0-9]{64}$/);
  assert.ok(!records.has(grant));
  records.add(grant);
  assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>previous&&finished>started);
  previous=finished;
  assert.equal(managementRestored,true);
  assert.equal(baselineMatched,true);
  assert.deepEqual([result.result,result.status,result.version,result.build,result.cleanup,result.productionApproved],
    ['OBSERVED','OBSERVED','17.5.1.6','0.0.25',true,false]);
  return result;
 });
}

test('Studio 1.06 paired deployment record covers 42 distinct batches',()=>{
 assert.ok(validate106(evidence('deployments',1,'2a1af364dff3fcbb032a64455002344b822e2869756cc665f02a31391d9bda6a')));
});
