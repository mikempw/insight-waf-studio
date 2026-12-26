// The real journal validators run on two copies of a synthetic history.
// Redirect only the test process's OS home. Production has no path override.
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import {syncBuiltinESMExports} from 'node:module';
import {dirname,join} from 'node:path';
import {copyFileSync,writeFileSync,readFileSync,mkdirSync,chmodSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {setup} from './rc64-disposition-fixture.mjs';
import {prospectiveReceipt} from '../lib/rc88-prospective.mjs';
import {driftReport} from '../lib/drift-diagnosis.mjs';
import {sandboxProgress} from '../lib/rc88-sandbox-progress.mjs';

const linux={skip:process.platform!=='linux'};
const sha=value=>createHash('sha256').update(value).digest('hex');
function fixture(t){
 const {path,save}=setup(t),homedir=dirname(path);
 const dir=join(homedir,'.local/state/insight-studio');
 const active=join(dir,'rehearsal/rc50.sqlite'),backup=join(dir,'rc57-incidents/rc50.sqlite');
 const manifest=join(dirname(backup),'expectations.json');
 for(const file of [active,backup])mkdirSync(dirname(file),{recursive:true,mode:0o700});
 const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,name:'lab'+id,mac:'02:00:00:00:00:0'+id,
  modules:id===1?'asm,ltm':'apm,ltm',running:sha('base'+id)}));
 function clone(file){copyFileSync(path,file);chmodSync(file,0o600)}
 clone(active);clone(backup);
 writeFileSync(manifest,JSON.stringify({targets,archive:sha(readFileSync(backup))}),{mode:0o600});
 const user=os.userInfo();
 const mock=t.mock.method(os,'userInfo',()=>({...user,homedir}));
 syncBuiltinESMExports();
 t.after(()=>{mock.mock.restore();syncBuiltinESMExports()});
 const clock=t.mock.method(Date,'now',()=>100000);
 function check(next,...input){
  const prior=[active,backup,manifest].map(f=>readFileSync(f));
  const result=sandboxProgress(...input);
  assert.deepEqual([active,backup,manifest].map(f=>readFileSync(f)),prior);
  assert.equal(result.schema,1);
  assert.equal(result.status,'HOLD');
  assert.equal(result.next,next);
  for(const field of ['historicalRecoveryVerified','exclusiveWriterProven','rollbackVerified',
   'serviceRecoveryVerified','reentryAuthorized','deploymentEnabled'])assert.equal(result[field],false);
  const ids=['history','baseline','backups','changes','rollback','restoration','eligibility'];
  assert.deepEqual(result.steps.map(s=>s.id),ids);
  const index=ids.indexOf(next);
  assert.deepEqual(result.steps.map(s=>s.state),ids.map((_,i)=>i<index?'EVIDENCED':i===index?'REQUIRED':'WAITING'));
  assert.doesNotMatch(JSON.stringify(result),/sqlite|private|192\.0\.2\.|[a-f0-9]{64}/);
  return result.steps;
 }
 return {check,clock,manifest,backup,retire(){save();clone(active)}};
}
function receipt(start,raw='current'){
 function sample(started){
  const profiles=['asm,ltm','apm,ltm'].map((modules,i)=>({modules,resolvers:'NONE',
   reason:i?'RAW_MATCH':'SOFTWARE_UPDATE_STATUS_ONLY',historicalBaselineMatched:i===1,
   updateLog:{sources:1,matchingLines:0,resolutionErrors:0,transportErrors:0,tlsErrors:0}}));
  return {...driftReport(profiles),purpose:'prospective-pair',challenge:randomUUID(),
   started,finished:started+23000,stateDigest:sha(raw),evidence:sha(randomUUID()),
   historicalBaselineMatched:false,scopedBaselineMatched:true,configuredObjects:0,runtimeObjects:0,
   exclusiveWriterProven:false,serviceRecoveryVerified:false};
 }
 return prospectiveReceipt([sample(start),sample(start+25000)],start+48000);
}

test('a fresh comparison advances only to protected appliance backups and never persists',linux,t=>{
 const {check,retire}=fixture(t),first=receipt(1000),last=receipt(51000);
 check('baseline');
 assert.equal(check('backups',first,last)[1].reason,'FRESH_PROSPECTIVE_COMPARISON_ONLY');
 check('baseline');
 retire();
 check('backups',first,last);
 check('baseline');
});

test('no local flag, restore drill, decision or altered receipt can count as appliance evidence',linux,t=>{
 const {check}=fixture(t),first=receipt(1000),last=receipt(51000);
 const flags={preflightBound:true,authorityVerified:true,exclusiveWriterProven:true,
  journalRestoreChecked:true,rollbackVerified:true,serviceRecoveryVerified:true,reentryAuthorized:true};
 for(const args of [[flags],[first],[first,flags],[first,last,flags],[first,first],[last,first],
  [first,receipt(51000,'drift')],[first,{...last,...flags}],[first,{...last,evidence:sha('private')}]])
  check('baseline',...args);
 const altered=structuredClone(last);
 altered.samples[0].runtimeObjects=1;
 check('baseline',first,altered);
 const active=Object.defineProperty({},'samples',{get(){throw Error('private')}});
 check('baseline',first,active);
});

test('stale, future or regressing time and changed original history invalidate progress',linux,t=>{
 const {clock,check,backup}=fixture(t),first=receipt(1000),last=receipt(51000);
 for(const at of [98999,109001]){
  clock.mock.mockImplementation(()=>at);
  check('baseline',first,last);
 }
 for(const at of [99999,110000]){
  const times=[100000,at];
  clock.mock.mockImplementation(()=>times.shift());
  check('history',first,last);
 }
 clock.mock.mockImplementation(()=>100000);
 writeFileSync(backup,'private');
 check('history',first,last);
});

test('an attended paired check proves the current baseline only for this invocation',linux,async t=>{
 const {clock,check,retire}=fixture(t);
 const {runChecklist,verifyChecklist}=await import('../lib/rc88-sandbox-progress.mjs');
 const archived=JSON.parse(readFileSync(new URL('rc91-ve-local-admission.json',import.meta.url)));
 const disks={verifiedStreams:2,bootSignatures:2,vmIdentitiesMatched:2,guestRestoreTested:false};
 const observe=async()=>{
  const r=structuredClone(archived);
  r.started=Date.now()+1;
  r.finished=r.started+100;
  r.checkpoint.capturedAt=r.started-5000;
  clock.mock.mockImplementation(()=>r.finished+10);
  return r;
 };
 const r=await runChecklist(observe,disks);
 verifyChecklist(r,true);
 assert.equal(r.progress.next,'backups');
 assert.equal(r.progress.steps[2].reason,'LICENSED_GUEST_RESTORE_UNVERIFIED');
 assert.equal(r.progress.steps[1].state,'EVIDENCED');
 assert.equal(r.unresolvedDrift,true);
 check('baseline',r);
 check('baseline');
 const plain=await runChecklist(observe);
 verifyChecklist(plain,false);
 assert.throws(()=>verifyChecklist(plain,true));
 for(const change of [a=>a.archives.verifiedStreams--,a=>a.archives.guestRestoreTested=true,
  a=>a.progress.next='changes',a=>a.progress.deploymentEnabled=true,a=>a.progress.steps[2].state='EVIDENCED']){
  const bad=structuredClone(r);change(bad);assert.throws(()=>verifyChecklist(bad,true));
 }
 await assert.rejects(runChecklist(async()=>r,disks));
 await assert.rejects(runChecklist(observe,{...disks,vmIdentitiesMatched:1}));
 await assert.rejects(runChecklist(async()=>{const current=await observe();retire();return current},disks));
});
