import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {project88,projectAccess88} from '../scripts/rc88-evidence.mjs';
import {compareTmsh} from './rc88-all-tmsh.mjs';

const receipt=i=>JSON.parse(readFileSync(new URL('./rc88-transactions-live-'+i+'.json',import.meta.url),'utf8'));

test('replay RC.88 validation-only TMSH observations in order without granting rollback credit',()=>{
 const common=compareTmsh([0,1,2].map(receipt));
 const service=receipt(3),access=receipt(4);
 assert.deepEqual(project88(service.pair,service.settings,service.settings.finished),service);
 const {recordedAt,batches,negativeControls,serviceRecoveryVerified,exclusiveWriterProven,...record}=access;
 assert.deepEqual(projectAccess88(record,record.finished),access);
 assert.ok(common.finished<service.pair.started&&service.settings.finished<access.started);
 assert.deepEqual(common.profiles,service.pair.profiles);
 const groups=[common,service,access];
 assert.deepEqual(groups.map(r=>[r.batches,r.negativeControls]),[[210,14],[88,4],[6,2]]);
 for(const r of groups){
  assert.equal(r.status,'HOLD');
  assert.equal(r.unchanged,true);
  assert.equal(r.validationOnly,true);
  assert.equal(r.rollbackVerified,false);
  assert.equal(r.deploymentEnabled,false);
 }
});

const read=name=>JSON.parse(readFileSync(new URL('./rc88-'+name+'.json',import.meta.url),'utf8'));
for(const [label,prior,current,forward] of [
 ['original','transactions-live','inverse-live','followup-live'],
 ['native','inverse-live','native-inverse','native-live-followup']
])test(`${label} settings, service and APM repeat retained all holds and matched the earlier observations`,()=>{
 const service=read(current+'-3'),access=read(current+'-4'),previous=read(prior+'-3');
 assert.deepEqual(project88(service.pair,service.settings,service.settings.finished),service);
 const {recordedAt,batches,negativeControls,serviceRecoveryVerified,exclusiveWriterProven,...record}=access;
 assert.deepEqual(projectAccess88(record,record.finished),access);
 assert.ok(read(forward).finished<service.pair.started&&service.settings.finished<access.started);
 for(const [first,repeat] of [[previous.pair,service.pair],[previous.settings,service.settings],[read(prior+'-4'),access]]){
  assert.ok(first.finished<repeat.started);
  assert.notEqual(first.evidence,repeat.evidence);
  const stable=({started,finished,evidence,recordedAt,...rest})=>rest;
  assert.deepEqual(stable(first),stable(repeat));
 }
 assert.deepEqual([service.batches,service.negativeControls,access.batches,access.negativeControls],[88,4,6,2]);
});
