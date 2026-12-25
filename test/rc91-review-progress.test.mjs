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
 assert.deepEqual(report.after,{accepted:2490,refused:0,warnings:26,total:2516});
 assert.deepEqual(report.definitive,{blocked:4141,passed:2223});
 assert.deepEqual([report.resolved,report.resolvedObservations],[2474,4966]);
 assert.equal(report.resultDigest,'59c7506b8a1735e6f0df5ecb4aee5f98d5f6aa03f5e4a4fc54f040c46fe7ec1d');
 assert.equal(report.changeDigest,'bdbffda3e3778508e48ffcbe5116bce0e1e2b50e9d30cf8a385e848cc666e64e');
 assert.deepEqual([report.freshDeviceChecks,report.liveRecoveryVerified,report.deploymentEnabled],[0,false,false]);
});
