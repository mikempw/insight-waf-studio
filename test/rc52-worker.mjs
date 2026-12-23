// Child process used exclusively for the attended crash trial.
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {rehearse} from '../lib/rehearsal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
assert.ok(process.send);
const [{plan,receipt,db,mode}]=await once(process,'message');
const journal=openJournal(db),scope=readinessScope(plan);
if(mode==='restart'){
 assert.equal(journal.approval(scope).consumed,true);
 assert.throws(()=>journal.begin(plan));
 assert.throws(()=>journal.record(scope,'APPLIED'));
 assert.deepEqual(journal.pending().filter(row=>row.target.toLowerCase()===plan.target.toLowerCase()),[{target:plan.target,scope,state:'APPLYING'}]);
 journal.record(scope,'QUARANTINED');
 journal.close();
 process.send({op:'quarantined'});
 process.disconnect();
}else{
 assert.equal(mode,'run');
 async function request(op,...args){
  process.send({op,args});
  const [reply]=await once(process,'message');
  return reply;
 }
 const session=poolSession(plan,{
  probe:phase=>request('probe',phase),
  inspect:()=>request('inspect'),
  apply:(before,digest)=>request('apply',before,digest),
  inverse:()=>assert.fail('Unexpected inverse before forced exit')
 },{journal});
 await rehearse({plan,receipt,session,journal});
 assert.fail('Expected controller termination before acknowledgement');
}
