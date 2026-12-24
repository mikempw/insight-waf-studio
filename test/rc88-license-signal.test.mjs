import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {licenseSignalScript} from './rc88-readback.mjs';

test('license inspection keeps the report on the VE and never approves readiness', {skip:process.platform!=='linux'},()=>{
 for(const [output,code,expected] of [
  ['License is invalid',0,'INVALID'],
  ['Active Modules\nSystem is not licensed',0,'INVALID'],
  ['Active Modules\nLicense is not valid',0,'INVALID'],
  ['Active Modules\n  LTM\nLicense Invalid',0,'INVALID'],
  ['LICENSE EXPIRED',1,'INVALID'],
  ['LICENSE REVOKED',0,'INVALID'],
  ['Unlicensed',0,'INVALID'],
  ['license yes',0,'UNKNOWN'],
  ['',0,'UNKNOWN'],
  ['Active Modules',1,'UNKNOWN'],
  ['Active Modules\nActive Modules',0,'UNKNOWN'],
  ['Active Modules\n  LTM',0,'MODULE_LIST_ONLY']
 ]){
  const input='tmsh(){ [[ "$*" == "-q show sys license" ]] || exit 91; echo "$fixture"; echo confidential-record; return "$rc"; }\n'+licenseSignalScript;
  const r=spawnSync('/bin/bash',['-s'],{input,encoding:'utf8',env:{PATH:'/usr/bin:/bin',fixture:output,rc:String(code)}});
  assert.equal(r.status,0);
  assert.equal(r.stderr,'');
  assert.equal(r.stdout,expected+'\n');
 }
});

test('the original pair reported active module headings only and retained both holds',async()=>{
 const {default:r}=await import('./rc88-original-license-signals.json',{with:{type:'json'}});
 assert.equal(r.status,'HOLD');
 assert.equal(r.licenseVerified,false);
 assert.equal(r.deploymentEnabled,false);
 assert.match(r.evidence,/^[a-f0-9]{64}$/);
 assert.ok(r.started>0&&r.finished>r.started);
 assert.deepEqual(r.signals,Array.from({length:2},()=>['MODULE_LIST_ONLY','MODULE_LIST_ONLY']));
});

test('two isolated boots demonstrate MCPD load but a ready flag cannot clear invalid licensing',async()=>{
 const {default:r}=await import('./rc88-isolated-boot.json',{with:{type:'json'}});
 assert.equal(r.status,'HOLD');
 assert.equal(r.source,'attended-isolated-console');
 assert.equal(r.copies.length,2);
 let last=0;
 for(const [i,copy] of r.copies.entries()){
  assert.equal(copy.manifestMatched,true);
  assert.equal(copy.diskGiB,[123,113][i]);
  assert.ok(copy.guestRamMiB<copy.archivedRamMiB);
  assert.equal(copy.samples.length,2);
  for(const s of copy.samples){
   assert.ok(s.sampledAt>last);
   last=s.sampledAt;
   assert.deepEqual(s.profiles,[i?'apm':'asm','ltm']);
   for(const field of ['version','build','running','loaded','active','standalone','nominal','config',
    'provision','licenseReadyFlag','licensePromptWarning','explicitLicenseInvalid'])assert.equal(s[field],true);
   assert.equal(s.services.mcpd,true);
   assert.equal(s.services.tmm,true);
  }
 }
 for(const field of ['trafficTested','committedRollbackTested','serviceRecoveryVerified',
  'licenseVerified','quarantineReleased','deploymentEnabled'])assert.equal(r[field],false);
});

import {baselineOutcome} from '../scripts/rc88-recheck.mjs';

test('matching snapshots never override a license failure on either appliance or observation',()=>{
 const ok='MODULE_LIST_ONLY',pair=()=>[[ok,ok],[ok,ok]],same={stateMatched:true};
 assert.deepEqual(baselineOutcome(same,pair()),{reason:'COMPARISON_ONLY',perProfile:[ok,ok],
  licenseVerified:false,rollbackVerified:false,exitCode:0});
 assert.equal(baselineOutcome({stateMatched:false},pair()).exitCode,1);
 for(const row of [0,1])for(const column of [0,1]){
  const samples=pair();
  samples[row][column]='UNKNOWN';
  assert.equal(baselineOutcome(same,samples).reason,'LICENSE_CHECK_INCOMPLETE');
  assert.equal(baselineOutcome(same,samples).exitCode,1);
  samples[1-row][column]='INVALID';
  const result=baselineOutcome(same,samples);
  assert.equal(result.reason,'LICENSE_INVALID');
  assert.equal(result.perProfile[column],'INVALID');
  assert.equal(result.exitCode,1);
  assert.equal(result.licenseVerified,false);
  assert.equal(result.rollbackVerified,false);
 }
 for(const bad of [null,[],[[]],new Array(2),[[ok,ok],[ok,'VALID']]])assert.throws(()=>baselineOutcome(same,bad));
});

test('replay the fresh paired observations without granting recovery credit',async()=>{
 const {default:first}=await import('./rc88-original-license-signals.json',{with:{type:'json'}});
 const {default:repeat}=await import('./rc88-license-recheck.json',{with:{type:'json'}});
 assert.ok(first.finished<repeat.started&&repeat.started<repeat.finished);
 assert.notEqual(first.evidence,repeat.evidence);
 assert.deepEqual(first.signals,repeat.signals);
 assert.equal(repeat.status,'HOLD');
 assert.equal(repeat.historicalBaselineMatched,false);
 assert.equal(repeat.deploymentEnabled,false);
 const result=baselineOutcome(repeat,repeat.signals);
 assert.equal(result.reason,'COMPARISON_ONLY');
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.licenseVerified,false);
});
