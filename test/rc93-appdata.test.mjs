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
