import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

test('published Temporal 1.0 campaign covers six distinct, restored standalone trials',()=>{
 const data=readFileSync(new URL('../evidence/temporal-controller.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(data).digest('hex'),'df0c5b6433bef13403f7e075acb9b311eec32df98f161759739a47585ea08692');
 const {release,source,scenario,crash,runs}=JSON.parse(data);
 assert.equal(release,'1.0');
 assert.match(source,/^[a-f0-9]{40}$/);
 assert.equal(scenario,'priority-5-15-5');
 assert.equal(crash,'worker-after-retention-before-ack');
 const remaining=new Set(['linux','win32','docker'].flatMap(p=>['asm,ltm','apm,ltm'].map(m=>p+'/'+m)));
 const grants=new Set();
 let last=0;
 for(const r of runs){
  assert.ok(remaining.delete(r.platform+'/'+r.modules));
  assert.match(r.trial,/^[a-f0-9]{64}$/);
  assert.match(r.grantDigest,/^[a-f0-9]{64}$/);
  grants.add(r.grantDigest);
  assert.ok(Number.isSafeInteger(r.started)&&Number.isSafeInteger(r.finished)&&last<r.started&&r.started<r.finished);
  last=r.finished;
  assert.deepEqual([r.version,r.build,r.result,r.status],['17.5.1.6','0.0.25','OBSERVED','OBSERVED']);
  assert.equal(r.productionApproved,false);
  for(const field of ['crashAfterRetention','temporalReconciled','replayRejected','cleanup','managementRestored','baselineMatched'])
   assert.equal(r[field],true,field);
  assert.deepEqual(r.history,['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']);
  assert.deepEqual(r.actions,['inspect','review','inspect','deploy','rollback']);
  assert.deepEqual(r.samples,[...'AABBA'].map(c=>c.repeat(16)));
 }
 assert.equal(remaining.size,0);
 assert.equal(grants.size,6);
});
