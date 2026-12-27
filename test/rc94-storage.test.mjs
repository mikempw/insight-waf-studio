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

import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {measured} from '../scripts/rc93-volume-review.mjs';

const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const sequence=[
 ['grow-copy','1d69458b38a5f68e450584db29390b17346464e540244b0d7b36bfb026f9f68a'],
 ['check-copy','f6145949b4a2a18d63bb22e26e54ac801d844992a67c6264ef8b45e7fa03974d'],
 ['grow-original','0f98914e0ed3f7f5d0f9efa5da899b9cc42dffe04acb5ba01132cc12d78677e7'],
 ['check-original','b4d3aa881c3d4e35025f71cd598c41a11cace51f91d2ba3b53c42ae8936b496a'],
];
test('replay the storage receipts in order against the frozen paired requests',()=>{
 const {volumes,reports,provisioned,licenseVerified,...base}=measured();
 let end=base.finished;
 assert.equal(volumes[1].wholeMiB,25115);
 assert.deepEqual(reports[1].rows.map(r=>r[2]),Array(12).fill('01071008:3'));
 for(const [file,pin] of sequence){
  const raw=readFileSync(new URL('rc94-ve-'+file+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(digest(raw),pin);
  const {delta,sha256}=JSON.parse(raw);
  const mode=file.replace('-','');
  const receipt=verifyStorage({...base,...delta},mode);
  assert.equal(digest(JSON.stringify(receipt)),sha256);
  assert.ok(receipt.started>end);
  end=receipt.finished;
  assert.deepEqual(receipt.checkpoint,base.checkpoint);
  assert.deepEqual(receipt.profiles,base.profiles);
  for(const field of ['rollbackVerified','serviceRecoveryVerified','deploymentEnabled','reentryAuthorized'])
   assert.equal(receipt[field],false);
  if(mode.startsWith('grow'))continue;
  assert.deepEqual(receipt.volume,{directoryKiB:33554432,filesystemKiB:33028976,
   blockBytes:4096,blocks:8257244,wholeMiB:32254});
  assert.deepEqual(receipt.reports,reports.map(batch=>({...batch,
   rows:batch.rows.map(([group,setting])=>[group,setting,'VALIDATED_DISCARDED'])})));
  assert.deepEqual(receipt.reports.map(b=>b.rows.length),[6,12]);
  for(const patch of [{restarted:false},{provisioned:true},{licenseVerified:true},
   {volume:volumes[1]},{volume:{...receipt.volume,wholeMiB:32768}},{reports:receipt.reports.slice(1)}])
   assert.throws(()=>verifyStorage({...receipt,...patch},mode));
 }
});
