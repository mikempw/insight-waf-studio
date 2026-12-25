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

test('RC.91 replay reduces review only for paired refusals on the frozen inputs',async()=>{
 const report=await reviewAudit();
 assert.deepEqual([report.groups,report.unique,report.observations],[96,8880,17882]);
 assert.deepEqual(report.before,{accepted:2490,refused:2474,warnings:26,total:4990});
 assert.deepEqual(report.after,{accepted:2490,refused:489,warnings:26,total:3005});
 assert.deepEqual([report.resolved,report.resolvedObservations],[1985,3986]);
 assert.equal(report.resultDigest,'e00df842c5f47ee2e91cfbe804e44afd31159f03939e2f06a0e05c68371c1caa');
 assert.equal(report.changeDigest,'45d0efa8b1ce9238837ef1b7166bea4d20208c4e360188fbff8f54e69cba0a6e');
 assert.deepEqual([report.freshDeviceChecks,report.liveRecoveryVerified,report.deploymentEnabled],[0,false,false]);
});
