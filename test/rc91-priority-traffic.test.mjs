import test from 'node:test';
import assert from 'node:assert/strict';
import {auditTraffic} from '../scripts/rc91-priority-traffic.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {priorityReplay} from '../public/rc91-priority-evidence.mjs';

test('Both historical HTTP transcripts match each round and retain startup failures',async()=>{
 const {results}=await auditTraffic();
 assert.deepEqual(results.map(r=>[r.before.success,r.after.success,r.rollback.success]),[[40,16,16],[29,0,16]]);
 await assert.rejects(priorityReplay('unknown'));
});

test('Synthetic missing and wrong replies cannot establish an exact match or repair a bad inverse',async()=>{
 const {inspect}=editInspector();
 const {base,change,rollback,request,observations}=structuredClone(await priorityReplay('normal'));
 const run=(undo=rollback)=>inspect(base,change,undo,JSON.stringify({...request,observations}));
 const phase=async()=> (await run()).flow.observations.after;
 observations.after[1][0]={member:null,status:null};
 assert.equal((await phase()).status,'INCOMPLETE');
 observations.after[1][0]=observations.rollback[1][0];
 assert.equal((await phase()).status,'MISMATCH');
 observations.after.reverse();
 assert.equal((await phase()).status,'UNSTABLE');
 observations.after[0]=observations.after[1].slice(1);
 assert.equal((await phase()).status,'INCOMPLETE');
 const wrong=await run(rollback.replace('priority-group 5','priority-group 10'));
 assert.equal(wrong.rollback_gate.verified,false);
 assert.equal(wrong.flow.observations.rollback.status,'UNRESOLVED');
});
