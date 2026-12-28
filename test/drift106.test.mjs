import test from 'node:test';
import assert from 'node:assert/strict';
import {hash} from '../lib/live-verify.mjs';
import {driftCase} from './qa106-fixtures.mjs';
import {checkDrift,driftScope} from './drift106.mjs';

test('synthetic drift transcript requires refusal before dispatch and both verified restorations',()=>{
 const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
 const summary={candidate:hash(driftCase.change),intervening:hash(driftCase.intervening),stale:'DRIFT',
  delivery:['RETAINED','NOT_SENT','RESTORED','RETAINED','RESTORED'],node:history.slice(),vlan:history.slice(),
  staleHistory:['REVIEWED'],staleStage:'SUPERSEDED',freshReceipt:true,replayRejected:true};
 const probes=Array(9).fill('A'.repeat(16));
 assert.deepEqual(checkDrift(summary,probes),{...summary,samples:probes});
 assert.equal(driftScope('other'),null);
 assert.equal(new Set(['win32','linux','docker'].map(driftScope)).size,3);
 for(const mutate of [
  s=>s.node.pop(),s=>s.vlan.pop(),s=>{s.intervening=s.candidate},
  s=>{s.stale='CONSUMED'},s=>{s.delivery[1]='UNCONFIRMED'},
  s=>s.staleHistory.push('DISPATCHING'),s=>{s.staleStage='REVIEWED'},
  s=>{s.freshReceipt=false},s=>{s.replayRejected=false},s=>s.delivery.reverse(),
  (_,p)=>p.pop(),(_,p)=>{p[0]='B'.repeat(16)}
 ]){
  const [s,p]=structuredClone([summary,probes]);
  mutate(s,p);
  assert.throws(()=>checkDrift(s,p),/DRIFT_UNCONFIRMED/);
 }
});
