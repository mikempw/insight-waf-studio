import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {parseVolume,volumeScript} from './rc93-appdata.mjs';

test('filesystem and directory sizes cannot be substituted for each other or rounded up',()=>{
 const raw='26128384\n25717852\n4096 6429463\n';
 assert.equal(parseVolume(raw).wholeMiB,25115);
 for(const bad of [raw+raw,raw.trim(),raw.replace('25717852','26128384'),raw.replace('4096','512'),
  raw.replace('6429463','6429464'),raw.replace('26128384','1000'),raw.replace('26128384','9999999999999999999')])
  assert.throws(()=>parseVolume(bad));
});
test('appdata inspection is fixed and does not resize',()=>{
 assert.ok(isInspection('appdata93'));
 assert.deepEqual(JSON.parse(request88('appdata-rc93').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_appdata_rc93',arguments:{}});
 assert.doesNotMatch(volumeScript,/modify|new-size|lvextend|resize2fs|reboot/);
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:volumeScript}).status,0);
});

import {confirmLimits,measured,volumeReview} from '../scripts/rc93-volume-review.mjs';
import limits from './rc93-ve-limits.json' with {type:'json'};
test('paired MCPD outcomes and disk diagnostics match only this window and profile',()=>{
 const r=measured();
 assert.deepEqual(r.volumes.map(v=>v.wholeMiB),[63501,25115]);
 assert.equal(confirmLimits(r,limits),28138);
 for(const change of [
  x=>x.diskLimitEvents.pop(), x=>x.diskLimitEvents.reverse(),
  x=>x.diskLimitEvents[0][0]=r.started-1,x=>x.diskLimitEvents[1][1]++,
  x=>x.diskLimitEvents[0][2]++,x=>x.code='01071009:3',x=>x.moduleProfile='asm,ltm'
 ]){
  const altered=structuredClone(limits);change(altered);
  assert.throws(()=>confirmLimits(r,altered));
 }
 for(const mutation of [
  x=>x.volumes.reverse(),x=>x.provisioned=true,x=>x.rollbackVerified=true,
  x=>x.reports[1].rows[0][2]='VALIDATED_DISCARDED',x=>x.serviceRecoveryVerified=true
 ]){
  const altered=structuredClone(r);mutation(altered);
  assert.throws(()=>confirmLimits(altered,limits));
 }
 const report=volumeReview();
 assert.equal(report.shortfallMB,3023);
 assert.equal(report.deploymentEnabled,false);
 assert.deepEqual(report.proposed,{directory:'/appdata',targetKiB:33554432,growthMiB:7252,
  remainingVgMiB:32904,rebootRequired:true,inPlaceShrink:false,restorePointRequired:true});
});
