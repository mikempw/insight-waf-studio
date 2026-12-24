// Summarize pinned observations. A repeated check counts as an execution,
// never as another qualified configuration or a committed restoration.
import assert from 'node:assert/strict';

function rollbackSummary({profiles,serviceBatches,platformBatches,serviceSuites,platformReport,...summary}){
 return summary;
}

export function veReleaseEvidence(history){
 const {rc88baseline:base,rc88baselineRepeat:comparison,rc88ve:first,rc88veRepeat:repeat,
  rc88parity:offline,rc88:pair,rc88repeat:second,rc88access:access,rc88rollback:rollback}=history;
 for(const r of [base,comparison,first,repeat]){
  assert.equal(r.status,'HOLD');
  assert.equal(r.quarantines,2);
  assert.equal(r.version,'17.5.1.6');
  assert.equal(r.build,'0.0.25');
  assert.deepEqual(r.profiles,base.profiles);
  for(const flag of ['exclusiveWriterProven','deploymentEnabled','rollbackVerified',
   'reentryAuthorized','historicalRecoveryVerified','serviceRecoveryVerified'])assert.equal(r[flag],false);
  assert.match(r.evidence,/^[a-f0-9]{64}$/);
  assert.ok(r.started<r.finished);
 }
 assert.equal(new Set([base,comparison,first,repeat].map(r=>r.evidence)).size,4);
 assert.deepEqual(comparison,{...base,archived:true,evidence:comparison.evidence,finished:comparison.finished});
 assert.equal(base.archived,false);
 assert.ok(base.stateMatched&&base.scopedBaselineMatched&&!base.historicalBaselineMatched);
 assert.ok(first.finished<base.started&&base.finished<comparison.finished&&comparison.finished<repeat.started);
 assert.deepEqual(first.suites,repeat.suites);
 assert.deepEqual(first.suites.map(s=>s.count),[69,20,6]);
 for(const r of [first,repeat]){
  assert.equal(r.recordedAt,new Date(r.finished).toISOString());
  assert.equal(r.batches,r.suites.reduce((n,s)=>n+s.count,0));
 }
 assert.deepEqual(rollback,{...pair,recordedAt:rollback.recordedAt});
 assert.equal(rollback.serviceBatches,80);
 assert.equal(rollback.platformBatches,8);
 assert.equal(rollback.negativeControls,4);
 // RC.91 repeats the same fixtures. Compare the new pair separately because
 // software update status also changed on the second VE between runs.
 const {rc91merge:merge,rc91priority:priority}=history;
 const {pair:service,platform,...total}=priority;
 const profiles=base.profiles.map(({modules})=>({modules,reason:'SOFTWARE_UPDATE_STATUS_ONLY'}));
 assert.deepEqual(merge,{...repeat,profiles,started:merge.started,finished:merge.finished,
  recordedAt:new Date(merge.finished).toISOString(),evidence:merge.evidence});
 assert.deepEqual(service.profiles,profiles);
 assert.equal(service.scopedBaselineMatched,true);
 assert.equal(service.historicalBaselineMatched,false);
 assert.deepEqual(total,{...rollbackSummary(rollback),recordedAt:new Date(platform.finished).toISOString()});
 const ids=new Set([base,comparison,first,repeat].map(r=>r.evidence));
 let end=Date.parse(rollback.recordedAt);
 for(const r of [merge,service,platform]){
  assert.ok(Number.isSafeInteger(r.started)&&Number.isSafeInteger(r.finished)&&end<r.started&&r.started<r.finished);
  end=r.finished;
  assert.match(r.evidence,/^[a-f0-9]{64}$/);
  assert.ok(!ids.has(r.evidence));
  ids.add(r.evidence);
  for(const key of ['result','status','version','build','unchanged','validationOnly','quarantines',
   'historicalRecoveryVerified','deploymentEnabled','reentryAuthorized','rollbackVerified'])
   assert.equal(r[key],rollback[key]);
 }
 assert.equal(service.purpose,'prospective-validation');
 assert.equal(service.exclusiveWriterProven,false);
 assert.equal(service.serviceRecoveryVerified,false);
 assert.deepEqual(service.suites,rollback.serviceSuites);
 assert.equal(service.batches,rollback.serviceBatches);
 assert.equal(service.negativeControls,rollback.negativeControls);
 assert.equal(platform.purpose,'readback-and-discard');
 assert.deepEqual(platform.report,rollback.platformReport);
 assert.equal(platform.report.outcome,'VALIDATED_ONLY');
 assert.equal(platform.report.rollbackVerified,false);
 assert.equal(platform.report.deploymentEnabled,false);
 assert.equal(platform.report.unchanged,true);
 assert.equal(platform.report.accepted.length,rollback.platformBatches);
 assert.equal(service.batches+platform.report.accepted.length,total.batches);
 // A paired read is a separate observation, never an additional execution.
 const latest=history.rc91baseline;
 assert.deepEqual(latest,{...base,profiles,started:latest.started,finished:latest.finished,evidence:latest.evidence});
 assert.ok(Number.isSafeInteger(latest.started)&&Number.isSafeInteger(latest.finished)&&
  end<latest.started&&latest.started<latest.finished);
 assert.match(latest.evidence,/^[a-f0-9]{64}$/);
 assert.ok(!ids.has(latest.evidence));
 const ltm=history.rc91ltm;
 const expectedRejections=['original-1','original-2','alternative-1'].flatMap(prefix=>
  ['combined','detached','monitor'].map(stage=>prefix+'-'+stage));
 assert.deepEqual(ltm.rejected,[expectedRejections,expectedRejections]);
 assert.deepEqual(ltm.profiles,['asm,ltm','apm,ltm']);
 assert.ok(Number.isSafeInteger(ltm.started)&&Number.isSafeInteger(ltm.finished)&&
  latest.finished<ltm.started&&ltm.started<ltm.finished);
 assert.match(ltm.evidence,/^[a-f0-9]{64}$/);
 assert.ok(!ids.has(ltm.evidence)&&ltm.evidence!==latest.evidence);
 for(const [key,value] of Object.entries({
  result:'OBSERVED',purpose:'ltm-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
  recordedAt:new Date(ltm.finished).toISOString(),perProfile:79,batches:140,negativeControls:18,
  originals:29,alternatives:5,rejectionCode:'MCPD_01020036_3_MONITOR_MISSING',unchanged:true,
  quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,historicalRecoveryVerified:false
 }))assert.equal(ltm[key],value);
 const {rc91recheck:recheck,rc91reviews:reviews}=history;
 ids.add(latest.evidence);
 ids.add(ltm.evidence);
 let previousEnd=ltm.finished;
 for(const fresh of [recheck,reviews]){
  const {started,finished,evidence}=fresh;
  assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&
   previousEnd<started&&started<finished);
  assert.match(evidence,/^[a-f0-9]{64}$/);
  assert.ok(!ids.has(evidence));
  ids.add(evidence);
  const original=fresh===recheck?latest:merge;
  assert.deepEqual(fresh,{...original,started,finished,evidence,
   ...(fresh===reviews?{recordedAt:new Date(finished).toISOString()}:{})});
  previousEnd=finished;
 }
 const runs=[pair,second,access,first,repeat,rollback,merge,total,ltm,reviews];
 let previous=0;
 for(const run of runs){
  assert.equal(run.validationOnly,true);
  assert.equal(run.deploymentEnabled,false);
  assert.equal(run.reentryAuthorized,false);
  assert.equal(run.rollbackVerified,false);
  const time=Date.parse(run.recordedAt);
  assert.ok(time>previous);
  previous=time;
  assert.ok(Number.isSafeInteger(run.batches)&&run.batches>0);
 }
 assert.equal(offline.offline,true);
 assert.equal(offline.freshDeviceEvidence,false);
 assert.equal(offline.deploymentEnabled,false);
 for(const k of ['accepted','replayed','review','invalidInverseBlocked']){
  assert.equal(offline[k],Object.values(offline.workflows).reduce((n,r)=>n+r[k],0));
 }
 assert.equal(offline.accepted,offline.replayed+offline.review);
 assert.equal(offline.invalidInverseBlocked,offline.accepted);
 return {lastRecordedAt:reviews.recordedAt,lastBaselineAt:new Date(recheck.finished).toISOString(),
  validationOnly:true,acceptedExecutions:runs.reduce((n,r)=>n+r.batches,0),
  expectedRejections:pair.negativeControls+second.negativeControls+access.negativeControls+rollback.negativeControls+total.negativeControls+ltm.negativeControls,
  mergeChecksPerRun:first.batches,mergeRuns:4,offlineReplayed:offline.replayed,offlineReview:offline.review,
  invalidInverseBlocked:offline.invalidInverseBlocked,committedRestorationsProven:0,deploymentEnabled:false};
}
