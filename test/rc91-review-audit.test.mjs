import test from 'node:test';
import {createHash} from 'node:crypto';
import prior from './rc91-ve-reviews.json' with {type:'json'};
import assert from 'node:assert/strict';
import {inverseAudit} from '../scripts/rc88-review-inverse.mjs';
import {recoveryDispositions} from '../scripts/rc88-recovery-dispositions.mjs';
import {readFileSync} from 'node:fs';
import {matchReviews,markdown} from '../scripts/rc91-review-audit.mjs';

test('the two VEs repeated all 95 validation-only checks with the same suite identities',()=>{
 const bytes=readFileSync('test/rc91-ve-reviews-repeat.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(bytes).digest('hex'),'2bece4af380fc12dd33d919933cc438382f4567d2ff487c4cb3e2bc594a5a3f9');
 const {started,finished,evidence,recordedAt,...result}=JSON.parse(bytes);
 assert.ok(started>prior.finished&&finished>started);
 assert.equal(new Date(finished).toISOString(),recordedAt);
 assert.notEqual(evidence,prior.evidence);
 assert.deepEqual({...result,started,finished,evidence,recordedAt},{...prior,started,finished,evidence,recordedAt});
 assert.deepEqual(result.suites.map(s=>[s.modules,s.count]),[['asm,ltm',69],['asm,ltm',20],['apm,ltm',6]]);
});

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
 assert.deepEqual([modeled.length,report.modeled,report.structuralOnly,report.missingPrior],[47,47,19,7]);
 assert.deepEqual(modeled.filter(c=>c.case<=31&&c.risk.startsWith('ASM_')).map(c=>[c.case,c.modules,c.risk,c.matchingLiteral]),
  [[30,'asm,ltm','ASM_ASSOCIATION',true],[31,'asm,ltm','ASM_DISABLED',true]]);
 const older=report.cases.filter(c=>c.modules==='asm,gtm,ltm'&&c.reason==='SERVICE_BEHAVIOR');
 assert.equal(older.length,16);
 assert.equal(report.originalWafMatches,16);
 assert.ok(older.every(c=>c.currentStrict==='PASS'&&c.risk==='ASM_ASSOCIATION'&&!c.matchingProfile&&
  !c.matchingLiteral&&c.observation?.source===c.source&&c.observation.modules===c.modules&&
  c.observation.receiptSha256==='6915d3818178d9a80a29ee967a40af1dd0a99cdb17e5e46272af2adb09e01dbc'&&
  c.observation.proposalSha256===c.proposal&&c.observation.accepted&&c.observation.unchanged));
 assert.ok(modeled.every(c=>c.modelDecision==='BLOCK'&&c.outcome==='MODELED_INVERSE'));
 assert.equal(markdown(report).match(/\| Modeled, blocked \|/g).length,47);
 assert.equal(markdown(report).match(/\| Structural only \|/g).length,19);
 assert.equal(markdown(report).match(/\| RC\.30 same profile \|/g).length,16);
 assert.ok(modeled.every(c=>c.historicalStrict==='REVIEW'&&c.reason==='SERVICE_BEHAVIOR'&&
  ['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(c.risk)));
 assert.equal(report.deploymentEnabled,false);
 assert.ok(report.cases.every(c=>!c.rollbackVerified&&!c.committedRollback&&c.decision==='HOLD'));
 assert.doesNotMatch(JSON.stringify(report),/@EPHEMERAL@|password|secret|admin-dn|\/Common\//i);
 for(const edit of [
  r=>r.cases[0].baseline='x',r=>r.cases[0].proposal='x',r=>r.cases[0].modules='other',
  r=>r.cases[0].rollbackVerified=true,r=>r.cases[0].template=!r.cases[0].template,
  r=>r.cases[1]={...r.cases[0],case:2},r=>r.cases.pop(),r=>r.omissions--,
  r=>r.wrongTargets++,r=>r.deploymentEnabled=true,r=>r.freshDeviceEvidence=true,
  r=>r.cases[31].observation=r.cases[32].observation,r=>r.cases[31].observation.unchanged=false,
  r=>r.cases[31].observation.modules='asm,ltm',r=>r.cases[31].observation.receiptSha256='x',
  r=>r.cases[31].observation.version='17.5.1.7',r=>r.cases[31].observation.accepted=false,
  r=>r.cases[31].generatedInverse=r.cases[31].inverse,r=>r.cases[31].risk=null,
  r=>r.cases[31].currentStrict='REVIEW',r=>r.cases[31].decision='REVIEW',
  r=>r.cases[31].outcome='STRUCTURAL_ONLY',r=>r.modeled--,r=>r.structuralOnly++
 ]){
  const changed=structuredClone(inverse);
  edit(changed);
  assert.throws(()=>matchReviews(changed,history));
 }
});
