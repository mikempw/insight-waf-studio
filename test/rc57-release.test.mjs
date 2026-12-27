import {controllerSchema,retirementSchema} from '../lib/journal-extensions.mjs';
import {guardedOperation} from './rc59-controller.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {cpSync,copyFileSync,existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
function dir(t){
  const path=mkdtempSync(join(tmpdir(),'rc57-'));
  t.after(()=>rmSync(path,{recursive:true,force:true}));
  return path;
}
function run(args=[],status=1,base=root){
  const proc=spawnSync(process.execPath,[join(base,'scripts/release-readiness.mjs'),...(args.length?args:['--general'])],{
    cwd:tmpdir(),encoding:'utf8',timeout:10000
  });
  assert.equal(proc.status,status,proc.stderr);
  const result=JSON.parse(proc.stdout);
  assert.equal(result.productionReady,false);
  assert.equal(result.deploymentEnabled,false);
  assert.equal(result.status,'BLOCKED');
  assert.deepEqual(result.scope.qualifiedOperations,[]);
  assert.equal(result.errors.length===0,status===1);
  return result;
}

test('release report separates historical outages, fixture recovery and validation-only evidence',()=>{
  const {evidence,historical,journal,blockers}=run();
  assert.equal(evidence.length,41);
  assert.deepEqual(historical.transactions94,historical.workflows94);
  const repeat=historical.haRepeat94;
  assert.deepEqual(repeat.map(r=>r.status),['WARNING','PASS','HOLD']);
  assert.deepEqual(repeat.map(r=>r.establishedOutcome),['CONNECTION_ERROR','SURVIVED','TIMEOUT']);
  assert.deepEqual(repeat.map(r=>r.newFailures),[1,0,6]);
  assert.ok(repeat.every(r=>r.serviceRecovered&&!r.deploymentEnabled));
  assert.equal(historical.workflows94.lostAckRecovered,2);
  assert.equal(historical.workflows94.productionApproved,false);
  assert.equal(historical.ha94.length,5);
  assert.ok(historical.ha94.every(r=>r.serviceRecovered&&!r.deploymentEnabled));
  assert.equal(historical.rc94.committedRollbackVerified,true);
  assert.equal(historical.rc94.liveServiceRecoveryVerified,true);
  assert.equal(historical.rc94.productionApproved,false);
  assert.deepEqual(historical.rc94.profiles,['asm,ltm','apm,ltm']);
  assert.equal(historical.rc88baseline.stateMatched,true);
  assert.equal(historical.rc88baseline.historicalBaselineMatched,false);
  assert.equal(historical.rc88baseline.quarantines,2);
  for(const key of ['exclusiveWriterProven','reentryAuthorized','historicalRecoveryVerified','serviceRecoveryVerified','rollbackVerified','deploymentEnabled'])
   assert.equal(historical.rc88baseline[key],false);
  assert.equal(historical.rc88ve.batches,95);
  assert.equal(historical.rc88ve.reentryAuthorized,false);
  assert.equal(historical.rc88access.batches,6);
  assert.equal(historical.rc88repeat.batches,88);
  assert.equal(historical.rc88.batches,88);
  assert.equal(historical.rc88.negativeControls,4);
  assert.equal(historical.rc88.quarantines,2);
  for(const flag of ['deploymentEnabled','rollbackVerified','historicalRecoveryVerified','reentryAuthorized','serviceRecoveryVerified','exclusiveWriterProven'])
   assert.equal(historical.rc88[flag],false);
  assert.equal(historical.rc87.declarations,125);
  assert.equal(historical.rc87.batches,20);
  assert.equal(historical.rc87.negativeControls,4);
  assert.equal(historical.rc87.quarantines,2);
  for(const flag of ['deploymentEnabled','rollbackVerified','historicalRecoveryVerified','reentryAuthorized'])
   assert.equal(historical.rc87[flag],false);
  assert.equal(historical.rc86.review.accepted,69);
  assert.equal(historical.rc86.review.differentProvisioning,32);
  assert.equal(historical.rc86.review.reentryAuthorized,false);
  assert.equal(historical.rc86.review.historicalRecoveryVerified,false);
  assert.equal(historical.rc86.batches,20);
  assert.equal(historical.rc86.deploymentEnabled,false);
  assert.equal(historical.rc86.rollbackVerified,false);
  assert.equal(historical.rc82.batches,20);
  assert.equal(historical.rc82.merge.length,29);
  assert.equal(historical.rc81.batches,20);
  assert.equal(historical.rc81.rollbackVerified,false);
  assert.equal(historical.rc80.validationOnly,true);
  assert.equal(historical.rc80.editor.batches,38);
  assert.equal(historical.rc80.editor.runtimeRestorations,0);
  assert.equal(historical.rc80.rollbackVerified,false);
  assert.equal(historical.rc80.deploymentEnabled,false);
  assert.equal(historical.rc77.validationOnly,true);
  assert.equal(historical.rc77.batches,176);
  assert.equal(historical.rc77.rollbackVerified,false);
  assert.equal(historical.rc77.deploymentEnabled,false);
  assert.equal(historical.rc74.status,'HOLD');
  assert.deepEqual(historical.rc74.profiles.map(p=>[p.updateLog.sources,p.updateLog.matchingLines]),[[14,1],[14,3]]);
  assert.equal(historical.rc73.status,'HOLD');
  assert.ok(blockers.some(b=>b.id==='historical_drift'));
  assert.deepEqual(historical.rc73.profiles,[
   {modules:'asm,ltm',historicalBaselineMatched:false,reason:'SOFTWARE_UPDATE_STATUS_ONLY',resolvers:'NONE'},
   {modules:'apm,ltm',historicalBaselineMatched:true,reason:'RAW_MATCH',resolvers:'PRESENT'}
  ]);
  assert.equal(historical.rc65.matchedDevices,2);
  assert.equal(historical.rc65.assessment.reason,'MISSING_SIGNED_DISPOSITION');
  assert.deepEqual(historical.rc65.availability,{policyPresent:false,endpointPresent:false,policyValidated:false});
  assert.equal(historical.rc64.assessment.reason,'MISSING_SIGNED_DISPOSITION');
  assert.equal(historical.rc64.matchedDevices,2);
  assert.equal(historical.rc64.assessment.reentryAuthorized,false);
  assert.equal(historical.rc64.assessment.deploymentEnabled,false);
  assert.equal(historical.rc72.acceptedBatches,96);
  assert.equal(historical.rc72.historicalBaselineMatched,false);
  assert.deepEqual(historical.rc72.driftedProfiles,['asm,ltm']);
  assert.equal(historical.rc72.currentRuntimeRestorations,0);
  assert.equal(historical.rc72.rollbackVerified,false);
  assert.equal(historical.rc70.acceptedBatches,32);
  assert.equal(historical.rc70.currentRuntimeRestorations,0);
  assert.equal(historical.rc70.productionQualified,false);
  assert.equal(historical.rc63.acceptedBatches,48);
  assert.equal(historical.rc63.currentRuntimeRequired,8);
  assert.equal(historical.rc63.currentRuntimeRestorations,0);
  assert.equal(historical.rc63.priorHttpRestorations,2);
  assert.equal(historical.rc63.productionQualified,false);
  assert.equal(historical.rc61.historicalBaselineMatched,true);
  assert.equal(historical.rc61.matchedDevices,2);
  assert.equal(historical.rc61.quarantines,2);
  assert.equal(historical.rc61.exclusiveWriterProven,false);
  assert.equal(historical.rc61.decision.reentryAuthorized,false);
  assert.deepEqual(historical.rc60,{forward:18,combined:18,explicitTagControls:2,
    modules:['asm,ltm','apm,ltm'],unchanged:true,validationOnly:true,rollbackVerified:false});
  assert.equal(historical.rc52.continuity.status,'HOLD');
  assert.equal(historical.rc52.continuity.failedAttempts,5);
  assert.equal(historical.rc52.attempts,32);
  assert.equal(historical.rc52.failedAttempts,5);
  assert.deepEqual(historical.rc52.resumeRoles,['active','active']);
  assert.equal(historical.rc52.crash,'QUARANTINED');
  assert.equal(historical.rc54.validationOnlyBatches,12);
  assert.equal(historical.rc54.rollbackVerified,false);
  assert.equal(historical.rc56.holdsAtReportTime,2);
  assert.equal(historical.rc58.matchedDevices,2);
  assert.equal(historical.rc58.decision.status,'HOLD');
  assert.equal(historical.rc58.decision.reentryAuthorized,false);
  assert.equal(journal.status,'NOT_INSPECTED');
  for(const id of ['recovery','continuity','adapter','inventory']) assert.ok(blockers.some(b=>b.id===id));
});

test('journal counts are read-only and include interrupted work without exposing details',t=>{
  const path=join(dir(t),'private.sqlite');
  openJournal(path).close();
  assert.equal(run(['--journal',path]).journal.pending,0);
  const db=new DatabaseSync(path);
  try{
    db.exec('UPDATE rehearsal_clock SET watermark=1');
    for(const state of ['QUARANTINED','APPLYING','VERIFIED','APPROVED','CANCELLED','RECOVERED_FAILURE']){
      const events=['APPROVED','STARTED','APPLYING','APPLIED','PROBED','RESTORING','RESTORED'];
      const chain=state==='CANCELLED'?['APPROVED',state]:state==='QUARANTINED'?events.slice(0,3).concat(state):
        events.includes(state)?events.slice(0,events.indexOf(state)+1):events.concat(state);
      db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)').run(state,'private-device-'+state,'secret-author','peer',1,2,state);
      for(const event of chain)db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,1)').run(state,event);
    }
  }finally{db.close()}
  const before=readFileSync(path);
  const report=run(['--journal',path]);
  assert.deepEqual(report.journal,{status:'OBSERVED',total:6,pending:2,quarantined:1,queued:1,controllerHeld:false,dispositions:0});
  assert.ok(report.blockers.some(b=>b.id==='pending'));
  assert.ok(report.blockers.some(b=>b.id==='disposition'));
  assert.doesNotMatch(JSON.stringify(report),/private-device|secret-author|private.sqlite/);
  assert.deepEqual(readFileSync(path),before);
});

test('missing and invalid journals fail closed without initialization',t=>{
  const path=join(dir(t),'missing.sqlite');
  run(['--journal',path],2);
  assert.equal(existsSync(path),false);
  writeFileSync(path,'invalid');
  run(['--journal',path],2);
  assert.equal(readFileSync(path,'utf8'),'invalid');
  run(['--approve'],2);
});

test('a changed observation and missing reports cannot masquerade as evidence',t=>{
  const base=dir(t);
  cpSync(join(root,'lib'),join(base,'lib'),{recursive:true});
  mkdirSync(join(base,'scripts'));
  mkdirSync(join(base,'test'));
  const script='scripts/release-readiness.mjs';
  copyFileSync(join(root,script),join(base,script));
  const file='test/rc52-live.json';
  writeFileSync(join(base,file),readFileSync(join(root,file),'utf8').replace('XXXXX','BBBBB'));
  const report=run([],2,base);
  assert.deepEqual(report.historical,{});
  assert.equal(report.errors.length,41);
});

test('controller incidents are visible even without a pending rehearsal',t=>{
  const path=join(dir(t),'lab.sqlite');
  openJournal(path).close();
  const db=new DatabaseSync(path);
  db.exec(controllerSchema);
  db.exec("INSERT INTO lab_controller VALUES(1,'private-owner','sample',1)");
  db.close();
  const result=run(['--journal',path]);
  assert.equal(result.journal.pending,0);
  assert.equal(result.journal.controllerHeld,true);
  assert.ok(result.blockers.some(b=>b.id==='controller'));
  assert.doesNotMatch(JSON.stringify(result),/private-owner/);
});

test('malformed authority data cannot reach inspection or dispatch',async t=>{
 for(const sql of [
  'DROP INDEX rehearsal_lock',
  'CREATE TABLE sqliteXunexpected(value TEXT)',
  'CREATE TABLE lab_controller(owner TEXT)',
  retirementSchema+' DROP TRIGGER retirement_no_delete',
  `UPDATE rehearsal_clock SET watermark=1;
   INSERT INTO rehearsals VALUES('scope','target','author','peer',1,10,'VERIFIED');
   INSERT INTO rehearsal_events VALUES(1,'scope','APPROVED',1),(2,'scope','VERIFIED',1)`
 ]){
  const path=join(dir(t),'broken.sqlite');
  openJournal(path).close();
  const db=new DatabaseSync(path);
  db.exec(sql);
  db.close();
  const before=readFileSync(path);
  assert.equal(run(['--journal',path],2).journal.status,'UNAVAILABLE');
  for(const op of ['review58','journal50']){
   let called=false;
   await assert.rejects(guardedOperation(path,op,()=>{called=true}));
   assert.equal(called,false);
  }
  assert.deepEqual(readFileSync(path),before);
 }
});

import {veReleaseEvidence} from '../lib/ve-release-evidence.mjs';
import reviews from './rc91-ve-reviews.json' with {type:'json'};
test('RC.91 distinguishes repeated validation from restoration and refuses inconsistent evidence',()=>{
 const {historical,veEvidence,blockers}=run();
 assert.deepEqual(veEvidence,{lastRecordedAt:reviews.recordedAt,lastBaselineAt:'2026-12-24T15:43:00.214Z',
  validationOnly:true,acceptedExecutions:878,
  expectedRejections:36,mergeChecksPerRun:95,mergeRuns:4,offlineReplayed:993,offlineReview:73,
  invalidInverseBlocked:1066,committedRestorationsProven:0,deploymentEnabled:false});
 assert.equal(blockers.filter(b=>b.basis==='qualification_required').length,9);
 for(const mutate of [
  x=>x.rc91reviews.evidence=x.rc91recheck.evidence,x=>x.rc91reviews.suites.reverse(),
  x=>x.rc91recheck.started=x.rc91ltm.finished,x=>x.rc91recheck.stateMatched=false,
  x=>x.rc91reviews.unchanged=false,x=>x.rc91reviews.rollbackVerified=true,
  x=>x.rc91ltm.rejected[0].pop(),x=>x.rc91ltm.negativeControls--,x=>x.rc91ltm.batches++,
  x=>x.rc91ltm.evidence=x.rc91baseline.evidence,x=>x.rc91ltm.unchanged=false,
  x=>x.rc91ltm.rollbackVerified=true,x=>x.rc91ltm.started=x.rc91baseline.finished,
  x=>x.rc91baseline.stateMatched=false,x=>x.rc91baseline.historicalBaselineMatched=true,
  x=>x.rc91baseline.evidence=x.rc91merge.evidence,x=>x.rc91baseline.started=x.rc91priority.platform.finished,
  x=>x.rc91priority.pair.suites.reverse(),x=>x.rc91priority.platform.report.accepted.reverse(),
  x=>x.rc91merge.suites.reverse(),x=>x.rc91merge.evidence=x.rc88ve.evidence,
  x=>x.rc91merge.profiles[1].reason='RAW_MATCH',x=>x.rc91priority.batches++,
  x=>x.rc91priority.pair.started=x.rc91merge.finished,x=>x.rc91priority.pair.batches--,
  x=>x.rc91priority.platform.report.accepted.pop(),x=>x.rc91priority.platform.report.rollbackVerified=true,
  x=>x.rc91priority.pair.historicalBaselineMatched=true,x=>x.rc91priority.platform.unchanged=false,
  x=>x.rc88rollback.rollbackVerified=true,x=>x.rc88rollback.serviceBatches--,
  x=>x.rc88rollback.recordedAt=x.rc88veRepeat.recordedAt,
  x=>x.rc88baselineRepeat.archived=false,x=>x.rc88veRepeat.started=x.rc88ve.started,
  x=>x.rc88veRepeat.evidence=x.rc88ve.evidence,x=>x.rc88veRepeat.suites.reverse(),
  x=>x.rc88parity.review--,x=>x.rc88parity.freshDeviceEvidence=true,x=>x.rc88veRepeat.rollbackVerified=true
 ]){
  const row=structuredClone(historical);
  mutate(row);
  assert.throws(()=>veReleaseEvidence(row));
 }
});
