import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {compareRepeat,repeatReport} from '../scripts/rc88-repeat-report.mjs';

// Only for exercising the comparator in memory. Never write these as receipts.
const first=part=>JSON.parse(readFileSync('test/rc88-full-live-'+part+'.json','utf8'));
function examples(){
 let end=first(6).finished;
 return Array.from({length:7},(_,part)=>{
  const row=first(part);
  row.started=end+1;
  row.finished=end+=2;
  row.evidence=createHash('sha256').update('synthetic repeat test '+part).digest('hex');
  return row;
 });
}

test('in-memory checks reject altered evidence, changed codes, missing guards and overlapping windows',async()=>{
 const samples=examples();
 const partial=await compareRepeat([samples[0],samples[6]]);
 assert.equal(partial.complete,false);
 assert.equal(partial.checks,766);
 assert.deepEqual(partial.parts,[0,6]);
 assert.equal(partial.deploymentEnabled,false);
 for(const parts of [[],[6,0],[1,1],[-1],[7],['0']])await assert.rejects(repeatReport(parts));
 const [base,next]=samples;
 for(const patch of [
  {finished:Date.now()+600000},{started:first(6).finished},{evidence:first(4).evidence},
  {unchanged:false},{deploymentEnabled:true},{rollbackVerified:true},{quarantines:1},
  {worker:'0'.repeat(64)},{inputs:next.inputs},{predictions:next.predictions},
  {profiles:base.profiles.toReversed()}
 ])await assert.rejects(compareRepeat([{...base,...patch}]));
 await assert.rejects(compareRepeat([base,{...next,started:base.finished}]),/Overlapping/);
 await assert.rejects(compareRepeat([base,{...next,evidence:base.evidence}]),/Reused/);
 const shifted=structuredClone(next);
 shifted.reports[1][90][2]='01020036';
 assert.equal((await compareRepeat([shifted])).diagnostics.length,1);
 shifted.reports[1][88]=[1,'MCPD_REJECTED','01020036'];
 await assert.rejects(compareRepeat([shifted]));
 const changed=structuredClone(samples.find(s=>s.reports[0].some(r=>r[1]==='MCPD_REJECTED')));
 const rejected=changed.reports[0].findIndex(r=>r[1]==='MCPD_REJECTED');
 assert.ok(rejected>=0);
 for(const rows of changed.reports)rows[rejected][2]='deadbeef';
 await assert.rejects(compareRepeat([changed]),/changed from first run/);
 changed.reports[0][rejected]=[0,'ACCEPTED'];
 await assert.rejects(compareRepeat([changed]),/changed from first run/);
});

test('all seven recorded repeat partitions independently reproduce both VE verdicts and predictions',async()=>{
 const report=await repeatReport();
 assert.equal(report.complete,true);
 assert.deepEqual(report.diagnostics,[{index:284,modules:'apm,ltm',prior:'01020056',current:'01020036',correction:282}]);
 assert.equal(report.checks,2706);
 assert.deepEqual(report.parts,[0,1,2,3,4,5,6]);
 assert.deepEqual(report.profiles,{
  'asm,ltm':{accepted:1034,rejected:313,warnings:6,pass:770,fail:131,review:452},
  'apm,ltm':{accepted:1034,rejected:313,warnings:6,pass:787,fail:131,review:435}
 });
 assert.equal(report.unchanged,true);
 assert.equal(report.validationOnly,true);
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.deploymentEnabled,false);
});
