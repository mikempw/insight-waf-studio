import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {snapshot,checks,run} from '../public/readiness.mjs';

test('public readiness snapshot matches pinned appliance evidence and offline release blockers',()=>{
 const script=fileURLToPath(new URL('../scripts/release-readiness.mjs',import.meta.url));
 const proc=spawnSync(process.execPath,[script,'--general'],{encoding:'utf8',timeout:10000});
 assert.equal(proc.status,1,proc.stderr);
 const report=JSON.parse(proc.stdout);
 const {rc52,rc65,rc72,rc73}=report.historical;
 assert.deepEqual(report.errors,[]);
 assert.deepEqual(run,report.historical.rc80);
 assert.equal(run.batches,report.historical.rc63.acceptedBatches+report.historical.rc70.acceptedBatches+rc72.acceptedBatches+run.editor.batches);
 assert.equal(run.uniqueInputs,100);
 assert.equal(run.negativeControls,10);
 assert.equal(run.cleanup,rc72.acceptedBatches);
 assert.equal(run.deploymentEnabled,false);
 assert.equal(run.rollbackVerified,false);
 assert.equal(report.journal.status,'NOT_INSPECTED');
 assert.equal(report.status,'BLOCKED');
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.productionReady,false);
 assert.deepEqual(report.scope.qualifiedOperations,[]);
 assert.equal(rc73.status,'HOLD');
 assert.equal(rc72.validationOnly,true);
 assert.equal(rc72.rollbackVerified,false);
 assert.deepEqual(snapshot,{
  release:'RC.94',status:report.status,deploymentEnabled:report.deploymentEnabled,
  version:report.scope.version,build:report.scope.build,
  quarantines:rc65.assessment.quarantines,dispositions:rc65.assessment.dispositions,
  acceptedBatches:rc72.acceptedBatches,currentRuntimeRestorations:rc72.currentRuntimeRestorations,
  failedAttempts:rc52.failedAttempts,attempts:rc52.attempts,
  establishedSessionsVerified:rc52.continuity.establishedSessionsVerified,
  profiles:rc73.profiles
 });
 assert.deepEqual(checks.map(([id])=>id).sort(),report.blockers.map(b=>b.id).sort());
 for(const [,name,action] of checks)assert.ok(name&&action.length>40);
 assert.doesNotMatch(JSON.stringify([snapshot,checks]),/[a-f0-9]{64}|https?:|password|BEGIN PRIVATE KEY/i);
});
