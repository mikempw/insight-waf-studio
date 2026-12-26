// Offline join only. A resource request is neither a configuration test
// nor a committed change. Never pass this report to a deployment adapter.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifyMaintenance} from '../test/rc91-maintenance.mjs';
import {diskReadback} from './rc91-review-readback.mjs';

const digest=data=>createHash('sha256').update(data).digest('hex');
export function sslObservations(){
 const raw=readFileSync(new URL('../test/rc91-ve-maintenance-ssl.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(digest(raw),'b85357ee00d61dea8d39f107e5c45dad8d72ee40b088d8825040750515517107');
 const {base,omission,repeats}=JSON.parse(raw);
 const disk=diskReadback();
 assert.deepEqual(base.checkpoint,disk.checkpoint);
 assert.deepEqual(base.profiles,disk.profiles);
 assert.ok(base.maintenance.capturedAt>disk.finished);
 verifyMaintenance(base,'postcompare');
 const {sha256:negativeHash,...negativeDelta}=omission;
 const negative={...base,...negativeDelta};
 assert.equal(digest(JSON.stringify(negative)),negativeHash);
 const noSetting=negative.maintenance;
 assert.deepEqual(noSetting,{...base.maintenance,sslBinding:'REJECTED 01070313:3'});
 assert.equal(negative.purpose,'postssl');
 assert.ok(negative.started>base.finished&&negative.finished>negative.started);
 const {sha256,...delta}=repeats.postssl;
 const paired={...base,...delta};
 assert.equal(digest(JSON.stringify(paired)),sha256);
 verifyMaintenance(paired,'postssl');
 assert.ok(paired.started>negative.finished);
 assert.deepEqual(paired.maintenance,{...base.maintenance,sslBinding:'VALIDATED_DISCARDED',
  savedAndRunning:['VALIDATED_DISCARDED','VALIDATED_DISCARDED']});
 return {base,negative,paired};
}
