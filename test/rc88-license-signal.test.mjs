import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {licenseSignalScript} from './rc88-readback.mjs';

test('license inspection keeps the report on the VE and never approves readiness', {skip:process.platform!=='linux'},()=>{
 for(const [output,code,expected] of [
  ['License is invalid',0,'INVALID'],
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
