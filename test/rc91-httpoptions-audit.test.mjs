import assert from 'node:assert/strict';
import test from 'node:test';
import {auditHttpOptions} from '../scripts/rc91-httpoptions-audit.mjs';

test('HTTP results bind to both VEs, paired alternatives and every undo omission',async()=>{
 const report=await auditHttpOptions();
 const keys=['originalFalsePasses','originalUnknown','originalBlockedAccepts',
  'modeled','structural','strictRejected','reviewRejected','alternatives','omissions','premature','configured'];
 const expected={
  httpoptions:[4,132,48,92,16,68,16,84,540,212,84],
  httpchains:[0,108,0,0,72,60,36,96,552,240,60],
  httpproxy:[0,60,0,0,20,20,20,40,152,76,0],
  httpmore:[4,76,20,76,0,20,0,20,380,152,76]
 };
 assert.deepEqual(Object.keys(report),Object.keys(expected));
 for(const [part,result] of Object.entries(report)){
  assert.deepEqual(keys.map(k=>result[k]),expected[part],part);
  assert.equal(result.originalErrors,result.originalFalsePasses,part);
  assert.equal(result.modeled+result.structural,result.counts.ACCEPTED,part);
  assert.equal(result.strictRejected+result.reviewRejected,result.alternatives,part);
  assert.equal(result.alternatives,result.counts.MCPD_REJECTED+(result.counts.SYNTAX_REJECTED??0),part);
 }
});
