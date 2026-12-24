import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {reviewBindings} from './rc88-review-bindings.mjs';

const report=await reviewBindings(),{rows}=report;
const controls=rows.map(r=>r.syntheticControl).filter(Boolean);
const distinct=new Map(controls.map(c=>[c.fingerprint,c]));
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');

test('all 73 bindings correspond to the exact numbered Markdown cases and preserve holds',()=>{
 const tool=fileURLToPath(new URL('./rc88-review-report.mjs',import.meta.url));
 const md=execFileSync(process.execPath,[tool],{encoding:'utf8',maxBuffer:2**20});
 const cases=md.split(/<a id="case-\d+"><\/a>/).slice(1);
 assert.equal(cases.length,73);
 assert.equal(rows.length,73);
 assert.equal(rows.filter(r=>r.matchingOriginalMerge).length,52);
 for(const [i,row] of rows.entries()){
  assert.equal(row.case,i+1);
  assert.ok(cases[i].includes('Original digest `'+row.original+'`'));
  assert.ok(cases[i].includes(row.profile+' · '+(row.matchingOriginalMerge?'matching':'different')+' merge profile'));
  assert.ok(row.checks.length>=2);
  assert.equal(row.status,'HOLD');
  if(row.scope==='CHANGED_SERVICE')assert.ok(cases[i].includes('Candidate digest `'+row.syntheticControl.proposal+'`'));
 }
 assert.equal(report.status,'HOLD');
 for(const key of ['freshDeviceEvidence','rollbackVerified','deploymentEnabled','reentryAuthorized'])
  assert.equal(report[key],false);
 assert.doesNotMatch(JSON.stringify(report),/password|@EPHEMERAL@|admin-dn|\/Common\/|192\.0\.2\.|delete ltm|modify sys/i);
});

test('controls bind worker, build, profile and exact baseline, proposal and inverse bytes',()=>{
 assert.equal(report.controls,67);
 assert.equal(controls.length,67);
 assert.equal(distinct.size,41);
 assert.equal(report.distinctControls,distinct.size);
 assert.equal([...distinct.values()].filter(c=>c.rc46Method==='live').length,31);
 assert.equal([...distinct.values()].filter(c=>c.missing.includes('MATCHING_PROFILE_VALIDATION')).length,31);
 for(const c of controls){
  assert.match(c.baseline,/^[a-f0-9]{64}$/);
  assert.match(c.proposal,/^[a-f0-9]{64}$/);
  assert.match(c.inverse,/^[a-f0-9]{64}$/);
  assert.ok(c.commands>=1);
  const inputs=[report.version,report.build,report.worker,c.profile,c.baseline,c.proposal,c.inverse];
  assert.equal(hash(inputs),c.fingerprint);
  assert.equal(c.mergeProfiles.includes(c.profile),!c.missing.includes('MATCHING_PROFILE_VALIDATION'));
  assert.ok(c.missing.includes('SERVICE_BEHAVIOR')&&c.missing.includes('INTERRUPTION_RECOVERY'));
 }
 const none=rows.filter(r=>!r.syntheticControl);
 assert.deepEqual(none.map(r=>r.scope).sort(),['FIRST_USE_BLOCKED','OMIT_IF_NOMINAL','OMIT_IF_NOMINAL',
  'SYNTHETIC_BINDS_ONLY','SYNTHETIC_BINDS_ONLY','SYNTHETIC_BINDS_ONLY']);
});

test('identical cleanup bytes do not identify a case or its starting profile',()=>{
 assert.equal(new Set(controls.map(c=>c.inverse)).size,22);
 assert.equal(report.distinctInverses,22);
 const groups=report.sharedInverseCases.map(ids=>ids.map(n=>rows[n-1].syntheticControl));
 assert.deepEqual(groups.map(g=>g.length),[27,16,2]);
 for(const group of groups){
  assert.equal(new Set(group.map(c=>c.inverse)).size,1);
  assert.ok(new Set(group.map(c=>c.fingerprint)).size>1);
 }
 const [a,b]=groups.at(-1);
 assert.equal(a.proposal,b.proposal);
 assert.notEqual(a.profile,b.profile);
 assert.notEqual(a.baseline,b.baseline);
});
