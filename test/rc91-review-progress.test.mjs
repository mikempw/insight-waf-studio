import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewAudit} from '../scripts/rc91-review-progress.mjs';
import {start,readReceipt,compareForecasts} from '../scripts/rc91-review-baseline.mjs';

test('RC.91 review progress requires the same paired rejection receipts',()=>{
 const before=start.results.find(row=>row.part==='controls');
 const current=structuredClone(before);
 for(const row of current.rows)row.strict='F'+row.strict.slice(1);
 assert.deepEqual(compareForecasts(before,current),[[0,0],[0,1]]);
 for(const side of [0,1]){
  for(const outcome of [[0,'ACCEPTED'],[1,'SYNTAX_ERROR'],[0,'WARNING'],null]){
   const receipt=readReceipt('controls');
   receipt.reports[side][0]=outcome;
   assert.throws(()=>compareForecasts(before,current,receipt),assert.AssertionError);
  }
  for(const [key,value] of [['strict','P'],['forecast','A']]){
   const invalid=structuredClone(current);
   invalid.rows[side][key]=value+invalid.rows[side][key].slice(1);
   assert.throws(()=>compareForecasts(before,invalid),assert.AssertionError);
  }
 }
 assert.throws(()=>readReceipt('absent'),assert.AssertionError);
 assert.throws(()=>compareForecasts(before,{...current,inputs:'different'}),assert.AssertionError);
});

test('RC.91 replay requires paired evidence for both accepted and refused changes on the frozen inputs',async()=>{
 const report=await reviewAudit();
 assert.deepEqual([report.groups,report.unique,report.observations],[96,8880,17882]);
 assert.deepEqual(report.before,{accepted:2490,refused:2474,warnings:26,total:4990});
 assert.deepEqual(report.after,{accepted:2016,refused:0,warnings:26,total:2042});
 assert.deepEqual(report.definitive,{blocked:4141,passed:2697});
 assert.deepEqual([report.resolved,report.resolvedObservations],[2948,6131]);
 assert.equal(report.resultDigest,'56bb4fb69085dafa129398e45447f8dbb30eaf02b620d514b8519b914e8eee71');
 assert.equal(report.changeDigest,'f6ccc32e54fc85f646cd66ee54636cf043e77f37cf877fcb27d146f3e2b2d974');
 assert.deepEqual([report.freshDeviceChecks,report.liveRecoveryVerified,report.deploymentEnabled],[0,false,false]);
});
