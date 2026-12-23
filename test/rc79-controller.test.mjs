import test from 'node:test';
import assert from 'node:assert/strict';
import {summaryFields} from '../lib/controller-summary.mjs';

test('local recovery indicator is fresh, count-only and never a deployment decision',()=>{
 const r={at:20000,pending:2,quarantined:2,dispositions:0,busy:false};
 const read=patch=>summaryFields(JSON.stringify({...r,...patch}),20000);
 assert.deepEqual(read({target:'private',deploymentEnabled:true}),r);
 for(const patch of [{at:9999},{at:20001},{pending:1},{quarantined:0},{busy:1},{dispositions:3},{pending:'2'}])
  assert.throws(()=>read(patch));
});
