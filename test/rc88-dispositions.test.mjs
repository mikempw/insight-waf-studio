import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {assertOriginalHold,bindObservation} from '../scripts/rc88-recovery-dispositions.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const run=(...args)=>spawnSync(process.execPath,['scripts/rc88-recovery-dispositions.mjs',...args],
 {encoding:'utf8',timeout:180000,maxBuffer:1024*1024});

test('all 73 original recovery decisions stay blocked despite paired acceptance and stronger alternative results',()=>{
 const command=run('--json');
 assert.equal(command.status,1,command.stderr);
 assert.equal(command.stderr,'');
 assert.doesNotMatch(command.stdout,/@EPHEMERAL@|\/Common\/|password|secret|private key|sys provision/i);
 const result=JSON.parse(command.stdout);
 assert.equal(result.status,'HOLD');
 assert.equal(result.validationOnly,true);
 for(const flag of ['freshDeviceEvidence','liveRecoveryVerified','rollbackVerified','reentryAuthorized','deploymentEnabled'])
  assert.equal(result[flag],false);
 assert.deepEqual(result.summary,{reviews:73,distinctInputs:67,blocked:73,profileUnavailable:21,
  exactLiteralObserved:50,templates:3,interruptedControls:402,counts:{
   UNREADABLE_DEPENDENCY:16,SERVICE_BEHAVIOR:47,TEMPORARY_CREDENTIAL:3,MISSING_PRIOR:4,
   CONFIRM_NOMINAL:2,FIRST_USE_RESIDUE:1}});
 assert.equal(result.rows.length,73);
 assert.equal(new Set(result.rows.map(r=>r.source)).size,73);
 assert.equal(new Set(result.rows.map(r=>r.proposal)).size,67);
 assert.equal(new Set(result.rows.map(r=>r.profile+'/'+r.proposal)).size,73);
 let otherPasses=0;
 for(const row of result.rows){
  assert.equal(row.recovery,'BLOCKED');
  assert.equal(row.strict,'REVIEW');
  assert.equal(row.prediction,'ACCEPTANCE_POSSIBLE');
  assert.match(row.proposal,/^[a-f0-9]{64}$/);
  assert.match(row.baseline,/^[a-f0-9]{64}$/);
  assert.deepEqual(row.observed.map(o=>o.modules),['asm,ltm','apm,ltm']);
  assert.equal(row.profileObserved,row.observed.some(o=>o.modules===row.profile));
  assert.equal(row.exactLiteralObserved,row.profileObserved&&!row.template);
  const receipt=JSON.parse(readFileSync('test/rc88-native-live-'+row.part+'.json'));
  for(const [i,entry] of row.observed.entries()){
   assert.equal(entry.native,'ACCEPTED');
   assert.equal(receipt.profiles[i].modules,entry.modules);
   assert.deepEqual(receipt.reports[i][row.ordinal],[0,entry.native]);
   assert.equal(receipt.predictions[i][row.ordinal],entry.strict);
   if(entry.strict==='PASS'){
    assert.notEqual(entry.modules,row.profile);
    otherPasses++;
   }
  }
  if(row.template)assert.equal(row.control,'SYNTHETIC_BINDS_ONLY');
  if(row.reason==='FIRST_USE_RESIDUE')assert.equal(row.control,'NONE');
 }
 assert.equal(otherPasses,4);
 const invalid=run('--release');
 assert.equal(invalid.status,2);
 assert.equal(invalid.stdout,'');
 assert.match(invalid.stderr,/incomplete/);
});

test('changed profile, digest, report slot, native result or permissions cannot satisfy a paired observation',async()=>{
 await prepareFull();
 const record=JSON.parse(readFileSync('test/rc88-native-live-0.json'));
 const plan=JSON.parse(readFileSync('test/rc88-native-forecast.json')).results[0];
 const cases=selectCases('rc88-full-asm-0'),proposal=cases[0].sha256;
 assert.equal(bindObservation(record,plan,cases,0,proposal).length,2);
 for(const patch of [
  r=>r.profiles.reverse(),r=>r.inputs='0'.repeat(64),r=>r.part=1,
  r=>r.build='0.0.24',r=>r.unchanged=false,r=>r.validationOnly=false,
  r=>r.deploymentEnabled=true,r=>r.rollbackVerified=true,r=>r.reentryAuthorized=true,
  r=>r.reports[0][0]=[0,'INCONCLUSIVE'],r=>r.reports[1][0]=[1,'MCPD_REJECTED','01020056'],
  r=>r.predictions[0][0]='PASS'
 ]){
  const wrong=structuredClone(record);
  patch(wrong);
  assert.throws(()=>bindObservation(wrong,plan,cases,0,proposal));
 }
 assert.throws(()=>bindObservation(record,plan,cases,1,proposal));
 const edited=structuredClone(cases);
 edited[0].text+=' ';
 assert.throws(()=>bindObservation(record,plan,edited,0,proposal));
 const changed=structuredClone(plan);
 changed.rows[0][0][1]='MODELED_PASS';
 assert.throws(()=>bindObservation(record,changed,cases,0,proposal));
});

test('the original strict rollback gate must agree with the input digests and both reports',async()=>{
 await prepareFull();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const base=modeledBaseline('asm,ltm'),change=selectCases('rc88-full-asm-0')[0].text;
 await ctx.onmessage({data:{mode:1,target:'17.5.1.6',strict:true,network:'',base,change}});
 const verify=t=>assertOriginalHold(t,hash(base),hash(change));
 verify(ctx.result);
 for(const mutate of [
  t=>t.change_report.sha256.proposal='0'.repeat(64),t=>t.change_report.sha256.baseline='1'.repeat(64),
  t=>t.change_report.sha256.rollback='2'.repeat(64),t=>t.rollback_gate.verified=true,
  t=>t.change_report.rollback.gate.status='VERIFIED',t=>t.status='PASS',
  t=>t.change_report.decision='READY_FOR_REVIEW',t=>t.native_verified=true,
  t=>t.generated_rollback.script='delete ltm virtual /Common/unrelated\n'
 ]){
  const t=structuredClone(ctx.result);
  mutate(t);
  assert.throws(()=>verify(t));
 }
});
