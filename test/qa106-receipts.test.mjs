import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {validate106} from './qa106-check.mjs';
const records=new Set();
function evidence(name,stage,digest){
 const data=readFileSync(new URL('../evidence/studio-106-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(data).digest('hex'),digest);
 const report=JSON.parse(data);
 assert.equal(report.version,'1.06');
 assert.equal(report.stage,stage);
 assert.match(report.source,/^[a-f0-9]{40}$/);
 let previous=0;
 return report.trials.map(({grant,trial,started,finished,managementRestored,baselineMatched,result})=>{
  assert.match(trial,/^[a-f0-9]{64}$/);
  assert.match(grant,/^[a-f0-9]{64}$/);
  assert.ok(!records.has(grant));
  records.add(grant);
  assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>previous&&finished>started);
  previous=finished;
  assert.equal(managementRestored,true);
  assert.equal(baselineMatched,true);
  assert.deepEqual([result.result,result.status,result.version,result.build,result.cleanup,result.productionApproved],
    ['OBSERVED','OBSERVED','17.5.1.6','0.0.25',true,false]);
  return result;
 });
}

test('Studio 1.06 paired deployment record covers 42 distinct batches',()=>{
 assert.ok(validate106(evidence('deployments',1,'2a1af364dff3fcbb032a64455002344b822e2869756cc665f02a31391d9bda6a')));
});

function paired(rows){
 const pairs=new Set(['linux','win32','docker'].flatMap(platform=>['asm,ltm','apm,ltm'].map(modules=>platform+'/'+modules)));
 for(const row of rows)assert.ok(pairs.delete(row.platform+'/'+row.modules));
 assert.equal(pairs.size,0);
}
function traffic(row,pattern){
 assert.deepEqual(row.samples,[...pattern].map(c=>c.repeat(16)));
}
test('interrupted workers never replayed an unacknowledged device operation',()=>{
 const rows=evidence('interruptions',2,'088807a6d9dd88528ce8a4a99b918f87039331581286117ac7aa6c4441280afc');
 assert.equal(rows.length,18);
 for(const scenario of ['before','commit','rollback']){
  const group=rows.filter(row=>row.scenario===scenario);
  paired(group);
  for(const row of group){
   const before=scenario==='before',rollback=scenario==='rollback';
   assert.equal(row.wave,scenario);
   assert.equal(row.restored,true);
   assert.equal(row.temporalReconciled,true);
   assert.equal(row.replayRejected,before?null:true);
   assert.equal(row.automaticReplay,false);
   assert.equal(row.delivery,before?'NOT_SENT':'UNCONFIRMED');
   assert.equal(row.guestExit,before?null:rollback?0:93);
   assert.deepEqual(row.verbs,['CLOSE','APPLY','RETAIN','RESTORE'].slice(0,before?1:rollback?4:2));
   assert.deepEqual(row.actions,['inspect','review','inspect','deploy','rollback'].slice(0,before?2:rollback?5:4));
   assert.deepEqual(row.history,['REVIEWED','DISPATCHING','RETAINED','RESTORING'].slice(0,before?1:rollback?4:2));
   traffic(row,before?'AAA':'AABAA');
  }
 }
});

test('retained changes survive process loss before the activity acknowledgement',()=>{
 const rows=evidence('retained',2,'f03d63c4b2119b9728c31fd8bcfd611949cd7fc623da974d80f111c2d962eeaf');
 paired(rows);
 for(const row of rows){
  assert.equal(row.crashAfterRetention,true);
  assert.equal(row.temporalReconciled,true);
  assert.equal(row.replayRejected,true);
  assert.deepEqual(row.actions,['inspect','review','inspect','deploy','rollback']);
  assert.deepEqual(row.history,['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']);
  traffic(row,'AABBA');
 }
});

test('paired MCPD diagnostics, accepted remedies and the independent rollback constraint',()=>{
 const rows=evidence('validation',3,'d44020193b94aafa820235aa1a96ff6bdf15f50c939ec69413f3e812c945d460');
 paired(rows);
 const expected=[
  ['missing-pool','FAIL','RUST_UNRESOLVED','01020036:3'],
  ['missing-pool-corrected','PASS','READY',null],
  ['missing-client-profile','REVIEW','RUST_UNRESOLVED','01020036:3'],
  ['missing-client-profile-corrected','PASS','READY',null],
  ['missing-vlan','REVIEW','RUST_UNRESOLVED','01070277:3'],
  ['missing-vlan-corrected','PASS','READY',null],
  ['fixed-tag','PASS','ROLLBACK_BLOCK',null],
  ['fixed-tag-combined','REVIEW','PAIR','01070061:3'],
  ['automatic-tag','PASS','READY',null],
  ['automatic-tag-combined','PASS','PAIR',null]
 ];
 for(const r of rows){
  assert.ok(r.unchanged&&r.validationOnly);
  assert.deepEqual(r.negative,rows[0].negative);
  assert.deepEqual(r.negative.map(n=>{
   assert.equal(n.rust,n.wasm);
   assert.equal(n.mcpd,n.code?'MCPD_REJECTED':'ACCEPTED');
   return [n.id,n.rust,n.guard,n.code];
  }),expected);
 }
});

test('stale approval stops before dispatch, both verified changes roll back under fresh receipts',()=>{
 const rows=evidence('drift',3,'7f724c6adb076a92c86d9e2315838ebbfd525d2a7c37bbb3574aca54a48c2724');
 paired(rows);
 for(const {drift:r} of rows){
  assert.equal(r.stale,'DRIFT');
  assert.deepEqual(r.delivery,['RETAINED','NOT_SENT','RESTORED','RETAINED','RESTORED']);
  assert.deepEqual(r.node,['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']);
  assert.deepEqual(r.vlan,r.node);
  assert.deepEqual(r.staleHistory,['REVIEWED']);
  assert.equal(r.staleStage,'SUPERSEDED');
  assert.ok(r.freshReceipt&&r.replayRejected);
  traffic(r,'AAAAAAAAA');
 }
});

test('paired mixed live transactions restore state and preserve sentinel traffic',async()=>{
 const rows=evidence('mixed',4,'5729cdbaa8af502fc040241e28dc58c326c025a36539e6dd5c491c84a066f1a2');
 paired(rows);
 const proposal=(await import('./qa106-fixtures.mjs')).mixedBatch;
 for(const {wave,batches} of rows){
  assert.equal(wave,'mixed');
  assert.equal(batches.length,1);
  const [r]=batches;
  assert.equal(r.group,wave);
  assert.equal(r.index,0);
  assert.equal(r.digest,createHash('sha256').update(proposal).digest('hex'));
  assert.deepEqual(r.history,['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']);
  assert.equal(r.replayRejected,true);
  traffic(r,'AAAA');
 }
});

test('paired browser live transactions restore state and preserve sentinel traffic',async()=>{
 const rows=evidence('browser',5,'1a3afc14d7eb2a555e8fc8b9566bf9e4058679956698f9a189939500538d1582');
 paired(rows);
 const proposal=(await import('./scope106.mjs')).fixtureGroups.service[0].split('\n')[0];
 for(const {wave,batches} of rows){
  assert.equal(wave,'browser');
  assert.equal(batches.length,1);
  const [r]=batches;
  assert.equal(r.group,wave);
  assert.equal(r.index,0);
  assert.equal(r.digest,createHash('sha256').update(proposal).digest('hex'));
  assert.deepEqual(r.history,['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']);
  assert.deepEqual(r.delivery,['RETAINED','RESTORED']);
  assert.equal(r.signOut,true);
  traffic(r,'AAAA');
 }
});
