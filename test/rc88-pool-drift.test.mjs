import test from 'node:test';
import assert from 'node:assert/strict';
import {poolSession} from '../lib/pool-session.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import {rehearse} from '../lib/rehearsal.mjs';

// Disposable local transport. The only state changes are to these variables
// and an in-memory journal. No controller or appliance is contacted.
const plan=Object.freeze({requestId:'rc88-drift',author:'maker',target:'synthetic-ve',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((field,i)=>[field,String(i+1).repeat(64)]))});
const drift='9'.repeat(64);

async function simulate({alter=(stage,r)=>r,lost=false}={}){
 const clock=()=>1000,journal=openJournal(':memory:',{clock});
 try{
  const scope=journal.approve(plan,'reviewer',9000);
  const receipt={...plan,scope,fullBaseline:plan.baseline,at:900,expires:8000,strict:true,
   state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
   unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
   reviewRequired:false,deploymentApproved:false};
  const edits=[],reads=['beforeApply','afterApply','beforeInverse','afterInverse','final'];
  let edited=false;
  const session=poolSession(plan,{
   inspect(){
    return alter(reads.shift(),{ready:true,active:true,settled:true,ha:plan.ha,version:plan.version,build:plan.build,
     running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile});
   },
   probe(phase){
    return alter(phase,{status:'PASS',failedAttempts:0,required:2,passed:2,servicePlan:plan.servicePlan});
   },
   apply(expected,digest){
    edits.push(['apply',expected,digest]);
    edited=true;
    if(lost)throw Error('lost acknowledgement');
    return alter('apply',{status:'CONFIRMED'});
   },
   inverse(expected,digest){
    edits.push(['inverse',expected,digest]);
    edited=false;
    return alter('inverse',{status:'CONFIRMED'});
   }
  },{journal});
  const result=await rehearse({plan,receipt,clock,journal,session});
  assert.equal(result.deploymentEnabled,false);
  assert.equal(journal.pending().length,result.status==='QUARANTINED'?1:0);
  return {status:result.status,edits};
 }finally{journal.close()}
}

const forward=['apply',plan.baseline,plan.proposal],inverse=['inverse',plan.expected,plan.inverse];
const outcomes=[
 ['baseline','CANCELLED',[]],['beforeApply','CANCELLED',[]],
 ['apply','RECOVERED_FAILURE',[forward,inverse]],['afterApply','QUARANTINED',[forward]],
 ['changed','RECOVERED_FAILURE',[forward,inverse]],['beforeInverse','QUARANTINED',[forward]],
 ['inverse','RECOVERED_FAILURE',[forward,inverse]],['afterInverse','QUARANTINED',[forward,inverse]],
 ['restored','QUARANTINED',[forward,inverse]],['final','QUARANTINED',[forward,inverse]]
];

test('reusing a synchronous result buffer cannot erase failures, partial apply or drift before recovery',async()=>{
 for(const [stage,status,edits] of outcomes){
  const result=await simulate({alter(name,reply){
   if(stage!==name)return reply;
   const clean={...reply};
   if('running' in reply)reply.running=drift;
   else if('failedAttempts' in reply)reply.failedAttempts=1;
   else reply.status='UNCONFIRMED';
   queueMicrotask(()=>Object.assign(reply,clean));
   return reply;
  }});
  assert.deepEqual(result,{status,edits},stage);
 }
});

test('untrusted evidence cannot supply its own then accessor to replace inspection data',async()=>{
 let reads=0;
 const result=await simulate({alter(stage,reply){
  if(stage!=='beforeInverse')return reply;
  return Object.defineProperty({...reply,profile:drift},'then',{get(){
   reads++;
   return resolve=>resolve(reply);
  }});
 }});
 assert.equal(reads,0);
 assert.deepEqual(result,{status:'QUARANTINED',edits:[forward]});
});

test('lost acknowledgement permits only the exact changed state to receive the approved inverse',async()=>{
 for(const stage of ['afterApply','beforeInverse','afterInverse','final']){
  for(const patch of [{running:drift},{profile:drift},{settled:false},{ready:false},{active:false}]){
   const result=await simulate({lost:true,alter:(name,r)=>Promise.resolve(stage===name?{...r,...patch}:r)});
   assert.deepEqual(result,{status:'QUARANTINED',edits:['afterApply','beforeInverse'].includes(stage)?
    [forward]:[forward,inverse]},stage);
  }
 }
 assert.deepEqual(await simulate({lost:true}),{status:'RECOVERED_FAILURE',edits:[forward,inverse]});
 assert.deepEqual(await simulate(),{status:'REHEARSED',edits:[forward,inverse]});
});
