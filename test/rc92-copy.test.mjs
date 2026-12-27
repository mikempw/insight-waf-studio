import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyCopy,verifyMaintenance} from './rc91-maintenance.mjs';
import {observations} from '../scripts/rc91-maintenance-review.mjs';

test('RC.92 paired copy checks retain the actual disposition of every fixed provisioning request',()=>{
 const raw=readFileSync(new URL('rc92-ve-copy.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),'ae351a9ee253889c3a712d3335444d817d887ba0b3b4fe78e9526d6e080e2ab3');
 const sample=verifyCopy(JSON.parse(raw));
 const {postcapacity}=observations();
 assert.ok(sample.started>postcapacity.finished);
 assert.deepEqual(sample.reports.map(p=>p.rows.length),[6,12]);
 assert.deepEqual(sample.reports[0],postcapacity.reports[0]);
 assert.deepEqual(sample.reports[1].rows.map(r=>r.slice(0,2)),postcapacity.reports[1].rows.map(r=>r.slice(0,2)));
 assert.deepEqual(sample.reports,postcapacity.reports);
 assert.ok(sample.reports[0].rows.every(row=>row[2]==='VALIDATED_DISCARDED'));
 assert.ok(sample.reports[1].rows.every(row=>row[2]==='01071008:3'));
 assert.throws(()=>verifyMaintenance(sample,'postcapacity'));
 for(const key of ['rollbackVerified','serviceRecoveryVerified','provisioned','deploymentEnabled','reentryAuthorized','deviceWritesEnabled'])
  assert.throws(()=>verifyCopy({...sample,[key]:true}));
 for(const copy of [{originalUnwritten:false},{temporaryGiB:114},{maintenanceMatched:true}])
  assert.throws(()=>verifyCopy({...sample,copy:{...sample.copy,...copy}}));
 for(const mutate of [
  r=>r.returned={serviceVerified:true},
  r=>r.profiles[0].drift='UNEXPLAINED_DRIFT',
  r=>r.checkpoint.compared[0].runningMatched=true,
  r=>r.reports[1].rows.pop(),
  r=>r.reports[1].rows[0][2]='COMMITTED',
  r=>r.reports[0].rows.reverse()
 ]){
  const changed=structuredClone(sample);
  mutate(changed);
  assert.throws(()=>verifyCopy(changed));
 }
});

test('returned disk observation cannot substitute for provisioning or rollback',async()=>{
 const {copyScript}=await import('./rc92-copy.mjs');
 const {verifyReturn}=await import('./rc91-maintenance.mjs');
 const {request88}=await import('../scripts/rc88-recheck.mjs');
 const {isInspection}=await import('./rc57-authority.mjs');
 const cmd=copyScript(123,true);
 assert.match(cmd,/echo RETURNED/);
 assert.doesNotMatch(cmd,/echo UNWRITTEN|qm (set|shutdown)|zfs destroy/);
 assert.ok(isInspection('return11492'));
 const call=JSON.parse(request88('return114-rc92').trim().split('\n').at(-1));
 assert.deepEqual(call.params,{name:'bigip_lab_return114_rc92',arguments:{}});
 const sample=JSON.parse(readFileSync(new URL('rc92-ve-copy.json',import.meta.url)));
 assert.throws(()=>verifyReturn(sample));
 const raw=readFileSync(new URL('rc92-ve-return.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const hash=s=>createHash('sha256').update(s).digest('hex');
 assert.equal(hash(raw),'ff8e0631a9b50cfed9451eabbabee42b5fa7bd3562bee9ef6f4ee8d858fb7d76');
 const {sha256,...delta}=JSON.parse(raw);
 const {reports,provisioned,licenseVerified,copy,...base}=sample;
 const observed=verifyReturn({...base,...delta});
 assert.ok(observed.started>sample.finished);
 assert.equal(hash(JSON.stringify(observed)),sha256);
 assert.deepEqual(observed.returned.bindings,['VALIDATED_DISCARDED','VALIDATED_DISCARDED']);
 for(const returned of [{diskGiB:124},{serviceVerified:true},{temporaryAttached:true},
    {maintenanceMatched:true},{bindings:['COMMITTED','VALIDATED_DISCARDED']}]){
  assert.throws(()=>verifyReturn({...observed,returned:{...observed.returned,...returned}}));
 }
 assert.throws(()=>verifyCopy(observed));
 assert.throws(()=>verifyMaintenance(observed,'postssl'));
});
