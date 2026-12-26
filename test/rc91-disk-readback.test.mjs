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

test('the pre-maintenance comparison matched and both later observations retained the same drift',async()=>{
 const {createHash}=await import('node:crypto');
 const {diskReadback}=await import('../scripts/rc91-review-readback.mjs');
 const sha=v=>createHash('sha256').update(v).digest('hex');
 const raw=readFileSync(new URL('rc91-disk-comparison.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'ed06eb524d2c41d58dcbc00d364a293f53adf4dd6f3d01839e2ba478ce487ca5');
 const {before,after,source}=JSON.parse(raw);
 assert.equal(source,'rc91-ve-disk-readback.json');
 const first=diskReadback();
 assert.ok(before.finished<first.started&&first.finished<after.started);
 assert.equal(before.checkpoint.capturedAt,first.checkpoint.capturedAt);
 const initial={...first};
 for(const k of ['authorization','independentApprovalRequired','deviceWritesEnabled','transactions','capacityValidated','disks','listings'])delete initial[k];
 for(const k of ['started','finished','purpose','checkpoint'])initial[k]=before[k];
 assert.equal(sha(JSON.stringify(initial)),before.sha256);
 matched(initial);
 const repeat={...first,started:after.started,finished:after.finished};
 assert.equal(sha(JSON.stringify(repeat)),after.sha256);
 verifyDiskListing(repeat);
 assert.throws(()=>matched(repeat));
});
