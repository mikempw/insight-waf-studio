import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {diskListingScript,parseDisk} from './rc91-disk-readback.mjs';
import {verifyDiskListing,verifyReviewListing,matched,requireMatch,readDiskPair} from './rc91-local-admission.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';

test('disk inspection is read-only and rejects ambiguous measurements',()=>{
 const script=diskListingScript();
 assert.doesNotMatch(script,/\b(modify|create|delete|load|save|submit|transaction|resize|reboot)\b/);
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
 assert.ok(isInspection('diskread91'));
 assert.deepEqual(JSON.parse(request88('diskread-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_diskread_rc91',arguments:{}});
 const raw='116736 40156 76360 0\n6291456\n122406567936\n';
 assert.equal(parseDisk(raw).sizeMiB,114*1024);
 for(const changed of [raw.trim(),raw+'1',raw.replace('40156','50156'),raw.replace('116736','115712'),raw.replace('0\n','-1\n')])
  assert.throws(()=>parseDisk(changed));
});
test('diagnostic cannot promote a changed disk into transaction admission',()=>{
 const r=JSON.parse(readFileSync(new URL('rc91-ve-review-final.json',import.meta.url)));
 const disk=parseDisk('116736 40156 76360 0\n6291456\n122406567936\n');
 Object.assign(r,{purpose:'disk-readback',transactions:0,capacityValidated:false,disks:[disk,disk]});
 assert.throws(()=>verifyDiskListing(r));
 r.checkpoint.comparison='DRIFT';
 r.checkpoint.compared[1].runningMatched=false;
 verifyDiskListing(r);
 assert.throws(()=>matched(r));
 assert.throws(()=>requireMatch({result:r}));
 assert.throws(()=>verifyReviewListing({...r,purpose:'review-listing'}));
 assert.throws(()=>readDiskPair(()=>({result:r})));
 for(const patch of [{capacityValidated:true},{transactions:1},{rollbackVerified:true},{deviceWritesEnabled:true},
    {deploymentEnabled:true},{disks:[disk]},{reentryAuthorized:true},{quarantines:0}])
  assert.throws(()=>verifyDiskListing({...r,...patch}));
 r.checkpoint.compared[1].readbackMatched=false;
 assert.throws(()=>verifyDiskListing(r));
});
