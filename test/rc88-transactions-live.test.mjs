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
