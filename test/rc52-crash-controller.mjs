// Child controller for the crash regression. Only the journal, coordinator,
// approval inbox and scoped dispatcher are real. "device" is a temp file.
import assert from 'node:assert/strict';
import {appendFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';
import {createApprovalInbox} from '../lib/approval-inbox.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {rehearse} from '../lib/rehearsal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const [mode,dir,point]=process.argv.slice(2);
assert.ok(process.send&&['run','restart'].includes(mode));
const clock=()=>500;
const journal=openJournal(join(dir,'controller.sqlite'),{clock});
const device=join(dir,'device');
const plan={requestId:'crash-test',author:'maker',target:'ve-test',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 baseline:'1'.repeat(64),expected:'2'.repeat(64),profile:'3'.repeat(64),postProfile:'4'.repeat(64),
 proposal:'5'.repeat(64),inverse:'6'.repeat(64),servicePlan:'7'.repeat(64),adapter:'8'.repeat(64)};
const scope=readinessScope(plan);
const receipt={...plan,scope,fullBaseline:plan.baseline,at:400,expires:900,strict:true,
 state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
 unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
 reviewRequired:false,deploymentApproved:false};
const state=()=>readFileSync(device,'utf8');
const history=()=>journal.history(scope).map(row=>row.event);
async function pause(name){
 if(name!==point||mode!=='run')return;
 process.send({name,history:history(),edits:state()});
 // Keep the open database and rehearsal alive until the parent kills us.
 await new Promise(()=>setInterval(()=>{},60000));
}
let calls=0;
const session=poolSession(plan,{
 async inspect(){
  calls++;
  const edited=state()==='A';
  return {running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
   ha:plan.ha,active:true,ready:true,settled:true,version:plan.version,build:plan.build};
 },
 async probe(phase){
  calls++;
  await pause(phase);
  return {status:'PASS',required:2,passed:2,failedAttempts:0,servicePlan:plan.servicePlan};
 },
 async apply(){
  calls++;
  await pause('beforeApply');
  appendFileSync(device,'A',{flush:true});
  await pause('afterApply');
  return {status:'CONFIRMED'};
 },
 async inverse(){
  calls++;
  await pause('beforeInverse');
  appendFileSync(device,'I',{flush:true});
  await pause('afterInverse');
  return {status:'CONFIRMED'};
 }
},{journal});
if(mode==='run'){
 const author={user:plan.author,role:'operator'};
 const inbox=createApprovalInbox({journal,clock});
 assert.equal(inbox.submit(author,plan,receipt),scope);
 inbox.approve({user:'peer',role:'admin'},{scope});
 await rehearse({...inbox.take(author,scope),session,clock,holdpoint:async()=>{
  await pause('holdpoint');
  return true;
 }});
 assert.fail('Controller did not reach the requested crash boundary');
}else{
 const original=history();
 const current=original.at(-1);
 const next={STARTED:'APPLYING',APPLYING:'APPLIED',APPLIED:'PROBED',
  PROBED:'RESTORING',RESTORING:'RESTORED',RESTORED:'VERIFIED'};
 assert.deepEqual(journal.pending(),[{target:plan.target,scope,state:current}]);
 assert.equal(journal.approval(scope).consumed,true);
 assert.throws(()=>journal.record(scope,next[current]));
 await assert.rejects(rehearse({plan,receipt,session,journal,clock}));
 assert.equal(calls,0);
 const competing={...plan,target:plan.target.toUpperCase(),requestId:'second'};
 const other=journal.approve(competing,'peer',900);
 assert.throws(()=>journal.begin(competing));
 assert.equal(journal.approval(other).consumed,false);
 assert.deepEqual(history(),original);
 journal.record(scope,'QUARANTINED');
 assert.throws(()=>journal.begin(competing));
 const result={history:history(),edits:state()};
 journal.close();
 process.send(result);
}
