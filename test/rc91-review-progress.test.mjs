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
 assert.deepEqual(report.after,{accepted:1973,refused:0,warnings:26,total:1999});
 assert.deepEqual(report.definitive,{blocked:4141,passed:2740});
 assert.deepEqual([report.resolved,report.resolvedObservations],[2991,6270]);
 assert.equal(report.resultDigest,'13aaf37b83b54ae4a13ead1532ae433c8962dd645dbe8269dcc820c4eb19a1be');
 assert.equal(report.changeDigest,'2fec3fa6be12a35ec810198e6f289905657f57ef55387163a3cddaf6f5359f86');
 assert.deepEqual([report.freshDeviceChecks,report.liveRecoveryVerified,report.deploymentEnabled],[0,false,false]);
});
