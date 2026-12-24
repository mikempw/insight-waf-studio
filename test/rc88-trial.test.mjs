import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,createHash} from 'node:crypto';
import {trialSummary} from './rc88-trial.mjs';
import {comparePair} from './rc88-pair.mjs';
import {isInspection} from './rc57-authority.mjs';
import services from './rc63-live.json' with {type:'json'};
import inverses from './rc70-live.json' with {type:'json'};

// Synthetic observations from the same comparator used by the attended trial.
// The expected stage lists are recorded references, never fresh validation.
const sha=value=>createHash('sha256').update(value).digest('hex');
function fixture(drift=true){
 const anchor=sha('manifest'),incident=sha('journal');
 const targets=[1,2].map(id=>({id,name:'fixture'+id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
  modules:id===1?'asm,ltm':'apm,ltm',running:sha('original'+id)}));
 const mapping=targets.map(t=>t.name+'\n'+t.mac);
 const lines=targets.map(t=>[t.mac,t.modules,'17.5.1.6 0.0.25 nominal Standalone',
  t.running,sha('ltm'+t.id),sha('network'+t.id)].join(' '));
 const previous={challenge:randomUUID(),started:100,finished:200};
 previous.evidence=sha(JSON.stringify([previous.challenge,anchor,incident,lines.map(sha),100,200]));
 const runtime=targets.map(t=>'EMPTY '+t.mac);
 const samples=[300,500,700].map((started,index)=>{
  const first=targets.map((t,i)=>lines[i].replace(t.running,drift&&!i?sha('updated'):t.running)+
   '\n'+t.running+(i?' PRESENT':' NONE')+'\nSIGNALS 2 '+index+' 0 0 0');
  return comparePair({anchor,incident,targets,mapping,previous,first,runtime,last:[...first],
   challenge:randomUUID(),started,finished:started+100});
 });
 const batches=structuredClone([services[0],inverses[0],services[1],inverses[1]]);
 return [samples,batches,sha('engine')];
}
function rejectMutations(mutations){
 const base=fixture();
 for(const mutate of mutations){
  const input=structuredClone(base);
  mutate(...input);
  assert.throws(()=>trialSummary(...input),String(mutate));
 }
}

test('paired trial counts only the fixed validated batches and never grants recovery or reentry',()=>{
 assert.ok(isInspection('pair88')&&!isInspection('pair88-write'));
 for(const drift of [true,false]){
  const input=fixture(drift),report=trialSummary(...input);
  assert.equal(report.status,'HOLD');
  assert.equal(report.batches,80);
  assert.equal(report.negativeControls,4);
  assert.equal(report.quarantines,2);
  assert.equal(report.validationOnly,true);
  assert.equal(report.historicalBaselineMatched,!drift);
  assert.equal(report.scopedBaselineMatched,true);
  assert.deepEqual(report.profiles.map(p=>p.reason),[drift?'SOFTWARE_UPDATE_STATUS_ONLY':'RAW_MATCH','RAW_MATCH']);
  for(const key of ['historicalRecoveryVerified','exclusiveWriterProven','rollbackVerified',
   'serviceRecoveryVerified','reentryAuthorized','deploymentEnabled'])assert.equal(report[key],false);
  assert.match(report.evidence,/^[a-f0-9]{64}$/);
  assert.deepEqual(trialSummary(...input),report);
  assert.notEqual(trialSummary(input[0],input[1],sha('other engine')).evidence,report.evidence);
  for(const sample of input[0]){
   for(const value of [sample.stateDigest,sample.challenge,sample.evidence])assert.ok(!JSON.stringify(report).includes(value));
   sample.evidence=sha(sample.evidence);
   assert.notEqual(trialSummary(...input).evidence,report.evidence);
  }
 }
});

test('reject incomplete, stale, overlapping, repeated or malformed observations',()=>{
 rejectMutations([
  s=>s.pop(),s=>s.push(s[0]),s=>s.reverse(),s=>delete s[1],s=>s[1].started=s[0].finished,
  s=>s[2].finished=s[2].started,s=>s[1].started+=0.5,s=>s[2].finished=s[2].started+60000,
  s=>{s[2].started+=1800000;s[2].finished+=1800000},
  s=>s[1].challenge=s[0].challenge,s=>s[2].evidence=s[0].evidence,
  s=>delete s[0].challenge,s=>s[1].challenge='wrong',s=>s[2].challenge=[s[2].challenge],
  s=>s[2].evidence=[s[2].evidence],s=>s[1].stateDigest=sha('changed'),
  s=>s[0].extra='undeclared',s=>s[1].scopedBaselineMatched=false,s=>s[2].unchanged=false,
  s=>s[0].quarantines=1,s=>s[1].runtimeObjects=1,s=>s[2].configuredObjects=1,
  s=>s[1].deploymentEnabled=true,s=>s[2].serviceRecoveryVerified=true,s=>s[1].reentryAuthorized=true,
  s=>s[2].version='21.1',s=>s[0].build='0.0.26'
 ]);
 const [samples,batches,engine]=fixture();
 for(const malformed of [undefined,null,'x',[engine]])assert.throws(()=>trialSummary(samples,batches,malformed));
});

test('reject swapped profiles, unknown drift, contradictory classification and malformed telemetry',()=>{
 rejectMutations([
  s=>s[1].profiles.reverse(),s=>s[0].profiles.pop(),s=>s[2].profiles[0].reason='UNEXPLAINED_DRIFT',
  s=>s[1].profiles[0].historicalBaselineMatched=true,s=>s[2].historicalBaselineMatched=true,
  s=>{s[1].profiles[0].reason='RAW_MATCH';s[1].profiles[0].historicalBaselineMatched=true;s[1].historicalBaselineMatched=true},
  s=>s[0].profiles[0].resolvers='PRESENT',s=>s.forEach(x=>x.profiles[0].resolvers='INCONSISTENT'),
  s=>delete s[2].profiles[1].resolvers,s=>delete s[0].profiles[1].updateLog,
  s=>s[1].profiles[0].raw='undeclared',s=>s[0].profiles[0].updateLog.extra=1,
  s=>s[2].profiles[0].updateLog.sources=20,s=>s[1].profiles[1].updateLog.sources=0,
  s=>s[0].profiles[1].updateLog.resolutionErrors=1,s=>s[1].profiles[1].updateLog.transportErrors=-1,
  s=>s[2].profiles[1].updateLog.tlsErrors=0.5,s=>s[0].profiles[1].updateLog.matchingLines=9999999
 ]);
});

test('both devices must match both exact recorded suites including their negative controls',()=>{
 rejectMutations([
  (_,b)=>b.pop(),(_,b)=>b.reverse(),(_,b)=>b[2]=b[0],(_,b)=>b[3].accepted.pop(),
  (_,b)=>b[0].accepted.reverse(),(_,b)=>b[1].explicitTag='CLEAN',(_,b)=>b[3].suite=sha('substitution'),
  (_,b)=>b[2].rollbackVerified=true,(_,b)=>b[1].outcome='APPLIED',(_,b)=>b[0].unchanged=false
 ]);
});
