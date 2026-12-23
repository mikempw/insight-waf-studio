import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {dual,dualUndo} from './rc29-network.mjs';
import {proveSequence,recoveryTable} from './rc29-rehearsal.mjs';

test('fixed network plan rejects changed scope or order',()=>{
 assert.throws(()=>recoveryTable([...dual,'save sys config']));
 assert.throws(()=>recoveryTable(dual,[...dualUndo].reverse()));
 assert.throws(()=>recoveryTable(dual.slice(1)));
 assert.throws(()=>recoveryTable(dual.map(c=>c.replace('1.1 {','1.3 {'))));
});
test('a single failed or ambiguous prefix withholds the whole plan',()=>{
 for(let stop=1;stop<=8;stop++){
   for(const defect of [{status:'REVIEW'},{baseline_objects:2},{rollback_gate:{verified:false}},
      {generated_rollback:{matches_baseline:true,script:''}},{staged_count:0},{change_report:{decision:'BLOCK'}}]){
     let calls=0;
     assert.throws(()=>proveSequence(()=>{
       const n=++calls;
       return {status:'PASS',baseline_objects:1,staged_count:n,change_report:{decision:'REVIEW'},
         rollback_gate:{verified:true},generated_rollback:{matches_baseline:true,script:recoveryTable()[n].join('\n')+'\n'},
         ...(n===stop?defect:{})};
     }));
     assert.equal(calls,stop);
   }
 }
});

test('recorded standalone HTTP samples bind to the fixed service and its inverse',()=>{
 const evidence=JSON.parse(readFileSync(new URL('./rc29-traffic.json',import.meta.url),'utf8'));
 assert.equal(evidence.fixtureSHA256,createHash('sha256').update(JSON.stringify([dual,dualUndo])).digest('hex'));
 assert.equal(evidence.mode,'standalone-sequential');
 assert.equal(evidence.deviceFailoverVerified,false);
 assert.equal(evidence.productionDeploymentApproved,false);
 assert.equal(evidence.runs.length,2);
 assert.deepEqual(evidence.runs[0].additionalRestoredPrefixes,[1,2,3,4,5,6,7]);
 for(const run of evidence.runs){
   for(const [a,b,missed] of [run.baseline,run.recovered]){
     assert.ok(Number.isInteger(a)&&a>0&&Number.isInteger(b)&&b>0);
     assert.equal(a+b,8);
     assert.equal(missed,0);
   }
   assert.deepEqual(run.outage,[0,8,0]);
   assert.deepEqual(run.monitorDuringOutage,['offline','available']);
   assert.equal(run.connectionsAtOutage,16);
   assert.equal(run.originalFingerprintRestored,true);
   assert.equal(run.hostCleanupVerified,true);
 }
});
