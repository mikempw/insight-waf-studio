import {test} from 'node:test';
import assert from 'node:assert/strict';
import rows from './rc94-ve-workflows.json' with {type:'json'};
import {checkWorkflows} from '../lib/rc94-results.mjs';

test('two real clean commits and two post-commit acknowledgement losses recovered on paired VEs',()=>{
 assert.deepEqual(checkWorkflows(rows),{
  completed:4,clean:2,lostAckRecovered:2,rollbackVerified:true,productionApproved:false
 });
 assert.throws(()=>checkWorkflows(rows.slice(0,3)));
 assert.throws(()=>checkWorkflows([rows[0],...rows.slice(0,3)]));
 for(const i of rows.keys()){
  for(const f of [
   r=>r.offline.rust='FAIL', r=>r.offline.wasm='FAIL',r=>r.offline.wrongInverse='PASS',
   r=>r.offline.decision='READY_FOR_REVIEW',r=>r.cleanup=false,r=>r.journals='VERIFIED',
   r=>r.calls.splice(r.calls.indexOf('inverse'),1),r=>r.calls.push('apply'),
   r=>r.samples.restored='A'.repeat(15),r=>r.samples.changed='A'.repeat(16),
   r=>r.productionApproved=true,r=>r.status=r.status==='REHEARSED'?'RECOVERED_FAILURE':'REHEARSED'
  ]){
   const bad=structuredClone(rows);f(bad[i]);
   assert.throws(()=>checkWorkflows(bad));
  }
 }
});
