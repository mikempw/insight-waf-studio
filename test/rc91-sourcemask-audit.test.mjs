import test from 'node:test';
import assert from 'node:assert/strict';
import {auditSourceMasks} from '../scripts/rc91-sourcemask-audit.mjs';
import {compareCounts} from '../scripts/rc91-sourcemask-history.mjs';

test('source masks match the original and new appliance trials with independent recovery checks',async()=>{
 const {history,sourcemask,sourcemore}=await auditSourceMasks();
 assert.deepEqual(sourcemask,{
  counts:{ACCEPTED:96,MCPD_REJECTED:32,SYNTAX_REJECTED:24,INPUT_REJECTED:24},
  originalErrors:16,originalFalsePasses:12,originalUnknown:24,
  modeled:76,structural:20,alternatives:80,omissions:480,premature:384,grouped:64
 });
 assert.deepEqual(sourcemore,{
  counts:{ACCEPTED:54,MCPD_REJECTED:8,SYNTAX_REJECTED:14,INPUT_REJECTED:12},
  originalErrors:12,originalFalsePasses:8,originalUnknown:14,blindDisagreements:0,blindUnknown:0,
  modeled:50,structural:4,alternatives:34,omissions:270,premature:216,grouped:50
 });
 assert.equal(history.sourceRequests,72);
 assert.equal(history.controlRequests,24);
 assert.equal(history.repeatRecords,4);
 assert.equal(history.customMaskTrafficVerified,false);
 assert.equal(history.appliedProfileKnown,false);
 assert.equal(history.deploymentEnabled,false);
 for(const [prefix,distinctGroups,consistent] of [[29,1,0],[30,2,0],[31,3,8],[32,4,24]]){
  const row=history.comparisons[prefix];
  assert.deepEqual(row.first,{arrangements:12,distinctGroups,consistent:12});
  assert.deepEqual(row.repeat,{arrangements:24,distinctGroups,consistent});
  assert.deepEqual(row.fastControl,{arrangements:12,distinctGroups,consistent:0});
 }
});
test('a shared observed backend cannot identify a persistence mask',()=>{
 const group=['one','one','one','one'];
 assert.equal(compareCounts({sources:[[12,0],[12,0]]},group).consistent,12);
 assert.equal(compareCounts({sources:[[12,0],[0,12]]},group).consistent,0);
 assert.equal(compareCounts({sources:[[0,12],[12,0]]},['a','b','c','d']).consistent,12);
 assert.throws(()=>compareCounts({sources:[[13,-1],[12,0]]},group));
 assert.throws(()=>compareCounts({sources:[[12,0],[12,0]]},['one']));
});
