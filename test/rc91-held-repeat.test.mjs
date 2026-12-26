import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {heldPlan} from './rc91-held-repeat.mjs';
import positions from './rc91-held-positions.json' with {type:'json'};
import {verifyMaintenance} from './rc91-maintenance.mjs';
import {sslObservations} from '../scripts/rc91-maintenance-review.mjs';
import {recheckHeld} from './ve-corpus.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');
test('the long read window applies only to both complete frozen verify-merge streams',async t=>{
 const {base}=sslObservations();
 const repeat={inputs:hash((await heldPlan()).join('')),order:hash(JSON.stringify(positions)),
  profiles:['asm,ltm','apm,ltm'],streams:['A'.repeat(1999),'A'.repeat(1999)],mode:'verify-merge',rollbackVerified:false};
 t.mock.method(Date,'now',()=>base.started+14400000);
 const finished=base.started+7200000;
 const run={...base,purpose:'postheld',finished,repeat};
 assert.throws(()=>verifyMaintenance({...base,finished},'postcompare'));
 assert.equal(verifyMaintenance(run,'postheld').rollbackVerified,false);
 for(const patch of [{finished:base.started+10800001},{deviceWritesEnabled:true},{rollbackVerified:true},
  {quarantines:0},{purpose:'postcompare'},{repeat:undefined},{repeat:{...repeat,inputs:'0'.repeat(64)}},
  {repeat:{...repeat,streams:repeat.streams.slice(1)}},{repeat:{...repeat,streams:[repeat.streams[0],'M'.repeat(1998)]}},
  {repeat:{...repeat,streams:[repeat.streams[0],'?'.repeat(1999)]}},{repeat:{...repeat,profiles:repeat.profiles.toReversed()}},
  {repeat:{...repeat,rollbackVerified:true}},{repeat:{...repeat,mode:'commit'}}])
  assert.throws(()=>verifyMaintenance({...run,...patch},'postheld'));
 for(const invalid of [[],[-1],['file'],[1.5],Array(128).fill(0)])
  assert.throws(()=>recheckHeld([], 'rc88-full-asm-0',null,invalid),/Unexpected held/);
});
