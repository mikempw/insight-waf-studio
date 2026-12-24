import test from 'node:test';
import assert from 'node:assert/strict';
import {compare88} from '../scripts/rc88-evidence.mjs';
import {rollbackRecheckAt} from '../public/readiness.mjs';
import first from './rc88-live.json' with {type:'json'};
import previous from './rc88-repeat.json' with {type:'json'};
import current from './rc88-rollback-recheck.json' with {type:'json'};

test('paired MCPD recheck has independent dry-run receipts and proves no committed rollback',()=>{
 for(const prior of [first,previous]){
  assert.deepEqual(compare88(prior,current),{observations:2,batchesPerRun:88,
   negativeControlsPerRun:4,recordedAt:rollbackRecheckAt,validationOnly:true,
   rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 }
 assert.equal(current.quarantines,2);
 assert.equal(current.serviceRecoveryVerified,false);
});
