import test from 'node:test';
import assert from 'node:assert/strict';
import {inverseAudit} from '../scripts/rc88-review-inverse.mjs';
import {recoveryDispositions} from '../scripts/rc88-recovery-dispositions.mjs';
import {readFileSync} from 'node:fs';
import {matchReviews,markdown} from '../scripts/rc91-review-audit.mjs';

test('all 73 unique review identities bind the latest merge receipt to current inverse checks',
 {skip:process.platform!=='linux'||process.arch!=='x64',timeout:120000},async()=>{
 const inverse=await inverseAudit(),history=await recoveryDispositions();
 const report=matchReviews(inverse,history);
 assert.equal(markdown(report),readFileSync('RC91-RECOVERY-REVIEWS.md','utf8').replaceAll('\r\n','\n'));
 assert.equal(report.reviews,73);
 assert.equal(report.distinctInputs,67);
 assert.equal(report.templates,3);
 assert.equal(report.matchingProfile,52);
 assert.equal(report.matchingLiteral,50);
 assert.equal(report.batches,95);
 assert.equal(report.committedRestorations,0);
 const modeled=report.cases.filter(c=>c.currentStrict==='PASS');
 assert.equal(modeled.length,31);
 assert.deepEqual(modeled.filter(c=>c.risk.startsWith('ASM_')).map(c=>[c.case,c.modules,c.risk,c.matchingLiteral]),
  [[30,'asm,ltm','ASM_ASSOCIATION',true],[31,'asm,ltm','ASM_DISABLED',true]]);
 const older=report.cases.filter(c=>c.modules==='asm,gtm,ltm'&&c.reason==='SERVICE_BEHAVIOR');
 assert.equal(older.length,16);
 assert.ok(older.every(c=>c.currentStrict==='REVIEW'&&c.risk===null&&!c.matchingProfile));
 assert.ok(modeled.every(c=>c.historicalStrict==='REVIEW'&&c.reason==='SERVICE_BEHAVIOR'&&
  ['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(c.risk)));
 assert.equal(report.deploymentEnabled,false);
 assert.ok(report.cases.every(c=>!c.rollbackVerified&&!c.committedRollback&&c.decision==='HOLD'));
 assert.doesNotMatch(JSON.stringify(report),/@EPHEMERAL@|password|secret|admin-dn|\/Common\//i);
 for(const edit of [
  r=>r.cases[0].baseline='x',r=>r.cases[0].proposal='x',r=>r.cases[0].modules='other',
  r=>r.cases[0].rollbackVerified=true,r=>r.cases[0].template=!r.cases[0].template,
  r=>r.cases[1]={...r.cases[0],case:2},r=>r.cases.pop(),r=>r.omissions--,
  r=>r.wrongTargets++,r=>r.deploymentEnabled=true
 ]){
  const changed=structuredClone(inverse);
  edit(changed);
  assert.throws(()=>matchReviews(changed,history));
 }
});
