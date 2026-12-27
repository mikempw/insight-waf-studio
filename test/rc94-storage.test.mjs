import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {storageGrant} from '../lib/rc91-studio-policy.mjs';
import {hostProof,scheduleScript,verifyStorage} from './rc94-storage.mjs';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import baseline from './rc93-ve-appdata.json' with {type:'json'};

test('storage scheduling is a separate authority and cannot request configuration or resize other paths',()=>{
 for(const kind of ['copy','original']){
  assert.equal(isInspection('grow'+kind+'94'),false);
  assert.equal(isInspection('check'+kind+'94'),true);
  const grant=storageGrant('grow'+kind+'94','a'.repeat(64),Date.now()+30000);
  assert.deepEqual([grant.target,grant.directory,grant.newKiB],['F5BIGIP2','/appdata',33554432]);
  for(const op of ['grow','check']){
   const call=JSON.parse(request88(op+kind+'-rc94').trim().split('\n').at(-1));
   assert.deepEqual(call.params,{name:'bigip_lab_'+op+kind+'_rc94',arguments:{}});
  }
 }
 assert.throws(()=>storageGrant('deployment','a'.repeat(64),1));
 assert.throws(()=>scheduleScript("';exit"));
 const script=scheduleScript('17.5.1.6 0.0.25 nominal Standalone'+(' '+'0'.repeat(64)).repeat(3));
 assert.deepEqual(script.match(/modify [^<]+/g),['modify sys disk directory /appdata new-size 33554432 ']);
 assert.doesNotMatch(script,/reboot|resize2fs|lvextend|save sys|modify sys provision/);
 for(const input of [script,hostProof(100,true),hostProof(100,false)]){
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input}).status,0);
 }
 assert.match(hostProof(100,true),/written@studio94appdata/);
 assert.match(hostProof(100,false),/unused1: \$tmpid/);
 assert.throws(()=>hostProof('100;exit',false));
});
test('scheduling is never a successful deployment, restart or completed resize',()=>{
 const {volumes,provisioned,licenseVerified,reports,...common}=baseline;
 const scheduled={...common,result:'SCHEDULED',purpose:'growcopy',validationOnly:false,unchanged:false,
  storage:{scheduledKiB:33554432,applied:false}};
 assert.equal(verifyStorage(scheduled,'growcopy').rollbackVerified,false);
 for(const key of ['deploymentEnabled','rollbackVerified','serviceRecoveryVerified','validationOnly','unchanged'])
  assert.throws(()=>verifyStorage({...scheduled,[key]:true},'growcopy'));
 assert.throws(()=>verifyStorage(scheduled,'groworiginal'));
 assert.throws(()=>verifyStorage(scheduled,'checkcopy'));
 assert.throws(()=>verifyStorage({...scheduled,storage:{...scheduled.storage,applied:true}},'growcopy'));
});
