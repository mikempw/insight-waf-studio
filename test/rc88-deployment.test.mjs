import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readinessScope,evaluateReadiness} from '../lib/rc47-readiness.mjs';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {deploymentSession} from '../lib/rc88-deployment-session.mjs';
import {deploymentSteps,deployPool} from '../lib/rc88-deployment.mjs';

const now=Date.now();
const plan={
  requestId:'request-1',author:'operator',target:'ve-a',operation:'ltm.pool.modify',probeCount:2,postProfile:'9'.repeat(64),expected:'7'.repeat(64),
  version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:'a'.repeat(64),
  baseline:'b'.repeat(64),proposal:'c'.repeat(64),inverse:'d'.repeat(64),
  servicePlan:'e'.repeat(64),adapter:'f'.repeat(64)
};
const scope=readinessScope(plan);
const {target,version,build,ha,baseline,proposal,inverse,profile,servicePlan,adapter}=plan;
const applied=plan.expected;
const records={
  offline:{scope,at:now-4000,status:'PASS',strict:true,rollback:true,unresolved:0},
  native:{scope,validationOnly:true,deploymentApproved:false,reviewRequired:false,risk:'READY_FOR_REVIEW',expires:now+60000,at:now-4000,state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',
    unchanged:true,rehearsed:true,profile,proposal,inverse,fullBaseline:baseline},
  recovery:{scope,at:now-4000,method:'live',postProfile:plan.postProfile,before:baseline,applied,readback:applied,restored:baseline,
    partialFailureRestored:true,timeoutReconciled:true,baselineFailures:0,changeFailures:0,restorationFailures:0,serviceAfterApply:'PASS',serviceAfterRestore:'PASS'},
  qualification:{scope,at:now-4000,transport:'MCP',independentReview:'PASS',reviewer:'assessor',adapter,auditReady:true,recoveryReady:true},
  approval:{scope,at:now-3000,reviewer:'reviewer',authorized:true,decision:'APPROVED',purpose:'deployment',
    consumed:false,expires:now+50000},
  reservation:{scope,at:now-2500,target,adapter,epoch:profile,exclusive:true,ownersFenced:true,expires:now+10000},
  service:{scope,at:now-2000,target,servicePlan,status:'PASS',failedAttempts:0,required:2,passed:2},
  inspection:{scope,at:now-1000,target,ha,active:true,ready:true,settled:true,version,build,profile,baseline}
};

test('even a complete synthetic evidence set cannot authorize a production write',async()=>{
 const dependencies={authority:null,journal:null,transport:null};
 assert.deepEqual(evaluateReadiness(plan,records,now).blockers,['PRODUCTION_DISABLED']);
 const result=await deployPool(plan,records,dependencies);
 assert.equal(result.status,'HOLD');
 assert.equal(result.dispatched,false);
 assert.ok(result.blockers.includes('PRODUCTION_DISABLED'));
});

// Exercise the pure protocol against a private database and an in-memory
// target. Never replace the release gate, open sockets or inject a live tool.
async function simulate(fault){
 const db=new DatabaseSync(':memory:');
 const journal=deploymentJournal(db),events=[],calls=[];
 let running=baseline;
 const session=deploymentSession(plan,{call(name,args){
  const {op,phase}=args;
  calls.push(phase??op);
  const echo={...args,exclusive:true};
  if(op==='inspect'){
   if(fault==='drift'&&calls.includes('changed'))running='8'.repeat(64);
   if(fault==='uncertain'&&calls.includes('apply'))throw Error();
   return {...echo,ha,version,build,ready:true,active:true,settled:true,
    license:fault==='license'?'INVALID':'VERIFIED',
    running,profile:running===baseline?profile:plan.postProfile};
  }
  if(op==='probe')return {...echo,status:'PASS',passed:plan.probeCount,
   failedAttempts:phase===fault||(phase==='changed'&&['stuck','restored','lost-inverse'].includes(fault))?1:0};
  if(args.expected!==running)throw Error();
  if(op==='apply'){
   if(fault==='no-change')throw Error();
   running=applied;
   if(fault==='lost')throw Error();
  }else if(op==='inverse'){
   if(fault!=='stuck')running=baseline;
   if(fault==='lost-inverse')throw Error();
  }else throw Error();
  return {...echo,status:'CONFIRMED'};
 }},records.reservation.epoch);
 const flow=deploymentSteps(plan);
 let step=flow.next();
 try{
  while(!step.done){
   const op=step.value;
   let reply;
   try{
    if(op==='begin')reply=journal.begin(plan);
    else if(op==='consume')reply=fault!=='approval';
    else if(['inspect','apply','inverse'].includes(op))reply=await session[op]();
    else if(['baseline','changed','restored'].includes(op))reply=await session.probe(op);
    else{
     if(op==='APPLIED'&&fault==='journal')throw Error();
     journal.record(scope,op);
     events.push(op);
    }
   }catch(error){step=flow.throw(error);continue}
   step=flow.next(reply);
  }
  assert.equal(journal.status(scope),step.value);
  return {outcome:step.value,events,calls,running};
 }finally{session.close();db.close()}
}

for(const [fault,outcome,writes] of [
 ['healthy','VERIFIED',1],['approval','CANCELLED',0],['baseline','CANCELLED',0],
 ['license','CANCELLED',0],['lost','RECOVERED',2],['changed','RECOVERED',2],
 ['no-change','RECOVERED',1],['lost-inverse','RECOVERED',2],['uncertain','QUARANTINED',1],
 ['drift','QUARANTINED',1],['stuck','QUARANTINED',2],['restored','QUARANTINED',2],
 ['journal','QUARANTINED',1]
])test('synthetic scoped deployment sequence / '+fault,async()=>{
 const r=await simulate(fault);
 assert.equal(r.outcome,outcome);
 const edits=r.calls.filter(c=>['apply','inverse'].includes(c));
 assert.deepEqual(edits,['apply','inverse'].slice(0,writes));
 if(outcome==='VERIFIED'){
  assert.equal(r.running,applied);
  assert.deepEqual(r.calls,['inspect','baseline','inspect','apply','inspect','changed','inspect']);
 }else if(outcome==='RECOVERED'){
  assert.equal(r.running,baseline);
  assert.deepEqual(r.calls.slice(-3),['inspect','restored','inspect']);
 }
});
