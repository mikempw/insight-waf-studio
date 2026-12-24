import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createApprovalInbox} from '../lib/approval-inbox.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {rehearse} from '../lib/rehearsal.mjs';

const author={user:'maker',role:'operator'},reviewer={user:'checker',role:'admin'};
const plan={author:author.user,target:'sandbox',requestId:'rc56',ha:'Standalone',
 version:'17.5.1.6',build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))};
const scope=readinessScope(plan);
const receipt={...plan,scope,fullBaseline:plan.baseline,at:500,expires:120000,strict:true,
 state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
 unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
 reviewRequired:false,deploymentApproved:false};

function setup(t,respond=()=>({}),stall){
 let at=1000,edited=false;
 const clock=()=>at,journal=openJournal(':memory:',{clock:()=>Math.max(1000,at)});
 t.after(()=>journal.close());
 const inbox=createApprovalInbox({journal,clock}),calls=[];
 function reply(name,data,signal){
  calls.push(name);
  if(stall?.(name,signal))return stall.pending;
  return {...data,...respond(name,n=>{at+=n})};
 }
 const session=poolSession(plan,{
  inspect:signal=>reply('inspect',{running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
   ready:true,active:true,settled:true,version:plan.version,build:plan.build,ha:plan.ha},signal),
  probe:(phase,signal)=>reply(phase,{status:'PASS',servicePlan:plan.servicePlan,required:16,passed:16,failedAttempts:0},signal),
  apply(before,change,signal){edited=true;return reply('apply',{status:'CONFIRMED'},signal)},
  inverse(before,change,signal){edited=false;return reply('inverse',{status:'CONFIRMED'},signal)}
 },{journal,timeoutMs:stall?30:120000});
 function approve(){
  inbox.submit(author,plan,receipt);
  inbox.approve(reviewer,{scope});
  return {...inbox.take(author,scope),session,clock};
 }
 return {approve,inbox,calls,journal};
}

test('unchanged scope cannot hide a missing or conflicting plan field on an assessment',async t=>{
 const {approve,inbox,calls,journal}=setup(t);
 const changes=[];
 for(const key of Object.keys(plan)){
  const missing={...receipt};
  delete missing[key];
  changes.push(missing,{...receipt,[key]:key==='probeCount'?1:'other'});
 }
 for(const change of changes)assert.throws(()=>inbox.submit(author,plan,change));
 const job=approve();
 for(const change of changes)await assert.rejects(rehearse({...job,receipt:change}));
 assert.deepEqual(calls,[]);
 assert.equal(journal.approval(scope).consumed,false);
 assert.equal((await rehearse(job)).status,'REHEARSED');
});

test('contradictory transport identity cannot be replaced with the expected ticket',async t=>{
 for(const conflict of [{target:'wrong'},{adapter:plan.profile},{scope:plan.profile},{seq:99}]){
  for(const phase of ['baseline','inspect','apply','changed','inverse','restored']){
   const {approve,calls}=setup(t,name=>name===phase?conflict:{});
   const result=await rehearse(approve());
   const blocked=['baseline','inspect'].includes(phase);
   assert.equal(result.status,blocked?'CANCELLED':phase==='restored'?'QUARANTINED':'RECOVERED_FAILURE',phase);
   assert.deepEqual(calls.filter(name=>['apply','inverse'].includes(name)),blocked?[]:['apply','inverse']);
  }
 }
});

test('stale or clock-reversed baseline service checks cancel before dispatch',async t=>{
 for(const delta of [30000,-1]){
  const {approve,calls}=setup(t,(name,advance)=>{if(name==='inspect')advance(delta)});
  const result=await rehearse(approve());
  assert.equal(result.status,'CANCELLED');
  assert.deepEqual(calls,['baseline','inspect']);
 }
});

test('approval expiry during a changed service check cannot prevent recovery',async t=>{
 const {approve,calls}=setup(t,(name,advance)=>{if(name==='changed')advance(120000)});
 const result=await rehearse(approve());
 assert.equal(result.deploymentEnabled,false);
 assert.deepEqual(calls.slice(-4),['inverse','inspect','restored','inspect']);
});

test('hung MCP calls never leave the journal waiting or race a late edit',async t=>{
 for(const [phase,status,writes] of [
  ['baseline','CANCELLED',[]],['inspect','CANCELLED',[]],
  ['apply','QUARANTINED',['apply']],['changed','RECOVERED_FAILURE',['apply','inverse']],
  ['inverse','QUARANTINED',['apply','inverse']],['restored','QUARANTINED',['apply','inverse']]
 ]){
  let release,aborted=false;
  function stall(name,signal){
   if(name!==phase)return false;
   signal.addEventListener('abort',()=>{aborted=true});
   return true;
  }
  stall.pending=new Promise(resolve=>{release=resolve});
  const {approve,calls,journal}=setup(t,undefined,stall);
  const result=await rehearse(approve());
  assert.equal(result.status,status,phase);
  assert.equal(aborted,true);
  const history=journal.history(scope);
  release({status:'CONFIRMED'});
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(journal.history(scope),history);
  assert.deepEqual(calls.filter(x=>x==='apply'||x==='inverse'),writes);
  if(phase==='apply'||phase==='inverse')assert.equal(calls.at(-1),phase);
  if(phase==='changed')assert.deepEqual(calls.slice(-5),['inspect','inverse','inspect','restored','inspect']);
  assert.equal(journal.pending().length,status==='QUARANTINED'?1:0);
 }
});
