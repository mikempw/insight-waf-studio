import assert from 'node:assert/strict';
import test from 'node:test';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import snapshot from '../public/qualification-data.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';

const report=await moduleCriteria();

test('CLI reproduces every distinct VE module checklist without device data or authorization',()=>{
 const tool=fileURLToPath(new URL('./rc88-module-criteria.mjs',import.meta.url));
 const output=execFileSync(process.execPath,[tool],{encoding:'utf8'});
 assert.deepEqual(JSON.parse(output),report);
 assert.doesNotMatch(output,/password|@EPHEMERAL@|private-key|admin-dn|vcmp|\/Common\/|192\.0\.2\./i);
 assert.equal(report.scope,'VE');
 assert.equal(report.status,'HOLD');
 for(const key of ['freshDeviceEvidence','rollbackVerified','deploymentEnabled','reentryAuthorized'])
  assert.equal(report[key],false);
 assert.deepEqual(report.totals,{cases:26,matchingMergeProfile:21,byControl:{
  OTHER_PROFILE_ONLY:16,SYNTHETIC_BINDS_ONLY:3,EXPLICIT_PRIOR_ONLY:4,OMIT_IF_NOMINAL:2,FIRST_USE_BLOCKED:1}});
 const seen=new Set();
 for(const c of report.cases){
  assert.equal(c.status,'HOLD');
  assert.match(c.sha256,/^[a-f0-9]{64}$/);
  assert.ok(c.required.length>=2&&c.required.every(s=>s.length>25));
  assert.equal(c.recorded.matching,c.recorded.mergeProfiles.includes(c.modules));
  assert.equal(c.required.some(s=>s.startsWith('Repeat the exact merge')),!c.recorded.matching);
  seen.add(c.modules+'/'+c.sha256);
 }
 assert.equal(seen.size,26);
 assert.equal(new Set(report.cases.map(r=>r.sha256)).size,20);
});

test('original visibility, interrupted groups, LDAP, residue and no-op controls retain distinct requirements',()=>{
 const hidden=report.cases.filter(c=>c.recorded.recovery==='HIDDEN_ON_ORIGINAL');
 assert.equal(hidden.length,17);
 assert.equal(hidden.filter(c=>c.required.some(s=>s.includes('all-or-nothing'))).length,4);
 for(const c of hidden){
  assert.notEqual(c.modules,c.recorded.otherProfile.modules);
  assert.equal(c.recorded.listings['asm,ltm'],'HIDDEN');
  assert.ok(c.required.some(s=>s.includes('readback')));
  if(c.family==='apm profile access')assert.ok(c.required.some(s=>s.includes('01070295')));
  if(c.family==='apm url-filter'){
   assert.equal(c.recorded.otherProfile.modules,'apm,asm,ltm,swg');
   assert.equal(c.recorded.listings['apm,ltm'],'READABLE');
   assert.ok(c.required.some(s=>s.includes('discard')));
  }
 }
 const ldap=report.cases.filter(c=>c.recorded.template);
 assert.equal(ldap.length,3);
 assert.equal(ldap.filter(c=>c.recorded.recovery==='TEMPORARY_OBJECT_REMOVED').length,2);
 for(const c of ldap){
  assert.equal(c.offline,'SYNTHETIC_BINDS_ONLY');
  assert.match(c.required.join(' '),/denied bind.*revoke.*no longer binds/);
 }
 const settings=report.cases.filter(c=>c.recorded.recovery.startsWith('RC47_'));
 assert.equal(settings.length,7);
 for(const c of settings){
  const evidence=c.recorded;
  const tests=c.required.join(' ');
  if(c.offline==='EXPLICIT_PRIOR_ONLY')assert.match(tests,/prior readback/);
  if(evidence.recovery==='RC47_RESIDUE')assert.match(tests,/original absence/);
  if(c.family==='analytics global-settings'){
   assert.equal(evidence.effectiveSetting,'MATCH');
   assert.equal(evidence.analyticsStanza,'ABSENT');
  }
  if(evidence.recovery==='RC47_UNCHANGED')assert.match(tests,/omit this redundant change/);
  if(c.modules==='asm,ltm,urldb'){
   assert.equal(evidence.effectiveSetting,'PROFILE_NOT_SAMPLED');
   assert.match(tests,/ModuleNotLicensed/);
  }
 }
});

test('missing or contradictory evidence rejects the entire checklist before publication',async()=>{
 const inputs=snapshot.rows.filter(r=>['platform','visibility','credentials'].includes(r.reviewAction));
 await assert.rejects(moduleCriteria(snapshot.rows.filter(r=>r!==inputs[0])));
 const altered=(select,edit)=>{
  const row=inputs.find(select);
  assert.ok(row);
  const copy=structuredClone(row);
  edit(copy);
  return snapshot.rows.map(r=>r===row?copy:r);
 };
 for(const edit of [r=>r.version='21.1',r=>r.build='0.0.26',r=>r.rollback=1,r=>r.verdict='PASS',
  r=>r.validation88.matching=false,r=>r.validation88.profiles.reverse(),r=>r.readback88.asm='READABLE',
  r=>r.recoveryControl.modules=r.modules,r=>r.recoveryControl.undo+='\n',r=>r.checkpoint.prefixes++])
  await assert.rejects(moduleCriteria(altered(r=>r.validation87.original==='ltm-corrected #15',edit)));
 await assert.rejects(moduleCriteria(altered(r=>r.reviewAction==='credentials',r=>r.validation88.template=false)));
 await assert.rejects(moduleCriteria(altered(r=>r.effectiveControl,r=>r.platformExercise.outcome='matched')));
 await assert.rejects(moduleCriteria(altered(r=>r.baselineControl,r=>r.baselineControl.undo+=' altered')));
});

test('all 26 held VE cases reject unsafe inverse reuse or failed directory probes on both starting states',()=>{
 assert.ok(Date.parse(report.repeatedAt)>Date.parse(report.recordedAt));
 let profiled=0,platform=0,directory=0,attempts=0;
 for(const row of report.cases){
  const {synthetic,blocked,originalDecision,existingDecision}=row.negativeControls;
  assert.equal(synthetic,true);
  assert.equal(row.status,'HOLD');
  assert.equal(new Set(blocked).size,blocked.length);
  attempts+=blocked.length;
  if(row.recorded.template){
   directory++;
   for(const baseline of ['existing','absent']){
    const checks=blocked.filter(c=>c.startsWith(baseline+'/')).map(c=>c.split('/')[1]);
    assert.deepEqual(checks,['allowedDenied','deniedAllowed','timeout','restoreFailed',
     'revocationFailed','stillValid','directoryDown','incomplete']);
   }
   assert.equal(originalDecision,undefined);
   assert.equal(existingDecision,undefined);
  }else{
   assert.equal(existingDecision,'FAIL');
   if(row.offline==='OTHER_PROFILE_ONLY'){
    profiled++;
    assert.deepEqual(blocked,['original-profile','already-present']);
    assert.equal(originalDecision,'REVIEW');
   }else{
    platform++;
    assert.deepEqual(blocked,['missing-prior','already-present']);
    assert.equal(originalDecision,'FAIL');
   }
  }
 }
 assert.deepEqual({profiled,platform,directory,attempts},{profiled:16,platform:7,directory:3,attempts:94});
});
