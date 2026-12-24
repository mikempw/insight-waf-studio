import assert from 'node:assert/strict';
import test from 'node:test';
import snapshot from '../public/qualification-data.mjs';
import {moduleQueue} from './rc88-module-queue.mjs';

const report=await moduleQueue();
const {proposals}=report;
const cases=proposals.flatMap(p=>p.originals);
const cells=proposals.flatMap(p=>p.comparison);

test('26 originals retain their own requirements across 20 exact inputs and 40 profile comparisons',()=>{
 assert.equal(new Set(proposals.map(p=>p.sha256)).size,20);
 assert.equal(new Set(cases.map(c=>c.modules+'/'+c.source)).size,26);
 assert.equal(cases.filter(c=>c.matchingMerge).length,21);
 assert.equal(cells.length,40);
 assert.ok(cases.every(c=>c.status==='HOLD'&&c.required.length>=2));
 assert.deepEqual(report.totals,{SEPARATE_APM_PLAN:4,LDAP_BIND_AND_RESTORE:3,EXPLICIT_PRIOR_ONLY:4,
  OMIT_IF_NOMINAL:2,FIRST_USE_BLOCKED:1,FILTER_RESTORE_REQUIRED:2,DIFFERENT_PROVISIONING:10});
 for(const key of ['freshDeviceEvidence','rollbackVerified','deploymentEnabled','reentryAuthorized'])
  assert.equal(report[key],false);
 assert.doesNotMatch(JSON.stringify(report),/password|@EPHEMERAL@|admin-dn|\/Common\/|192\.0\.2\./i);
});

test('separate recorded removals coexist with two rejected combined APM batches',()=>{
 const eligible=cells.filter(c=>c.alternate);
 assert.equal(eligible.length,4);
 assert.ok(eligible.every(c=>c.modules==='apm,ltm'&&c.historicalMethod==='live'&&c.alternate.scope==='SEPARATE_PLAN_ONLY'));
 assert.deepEqual(eligible.map(c=>c.combined).sort(),
  ['NO_RECORD','REJECTED_01070295:3','REJECTED_01070295:3','VALIDATED_ONLY']);
 assert.equal(cells.filter(c=>c.combined==='VALIDATED_ONLY').length,6);
 for(const p of proposals.filter(p=>p.template||p.family==='apm url-filter'))
  assert.ok(p.comparison.every(c=>!c.alternate));
 assert.equal(proposals.filter(p=>p.comparison.every(c=>c.visibility==='HIDDEN')).length,10);
});

test('a matching source on a different profile cannot substitute for an APM receipt',async()=>{
 const rows=snapshot.rows.map(row=>row.modules==='apm,ltm'&&row.sources.some(s=>s[1]==='rc29-apm-controls #8')
  ?{...row,modules:'asm,ltm'}:row);
 await assert.rejects(moduleQueue(rows),{code:'ERR_ASSERTION'});
});
