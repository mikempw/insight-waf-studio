import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {servePoolMcp,servePoolTrialMcp} from '../lib/pool-mcp-service.mjs';
import {openPoolMcp,openPoolTrialMcp} from '../lib/rc88-deployment-mcp.mjs';
import {openTrialSession} from '../lib/pool-trial-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const plan=Object.freeze({requestId:'single-use',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,profile:'a'.repeat(64),
 baseline:'b'.repeat(64),expected:'c'.repeat(64),...priorityDigests,
 postProfile:'d'.repeat(64),servicePlan:'e'.repeat(64),adapter:'f'.repeat(64)});
const epoch='5'.repeat(64),scope=readinessScope(plan);

for(const [label,open,serve] of [
 ['deployment client',openPoolMcp,servePoolTrialMcp],
 ['deployment service',openPoolTrialMcp,servePoolMcp]
]){
 test('a rehearsal channel cannot be shared with a '+label,async()=>{
  const input=new PassThrough(),output=new PassThrough();
  let calls=0;
  const touch=()=>{calls++;return true};
  const done=serve({input,output,plan,epoch,adapter:{call:touch},journal:{begin:touch},
   authority:{checkOriginal:touch,claimDispatch:touch,claimRehearsal:touch}});
  await assert.rejects(open(plan,epoch,{stdin:input,stdout:output}));
  assert.equal(await done,'HOLD');
  assert.equal(calls,0);
 });
}

test('a trial needs its own claim and immutable command pair before any stream access',async()=>{
 const base={plan,epoch,authority:{claimDispatch:()=>true}};
 await assert.rejects(servePoolTrialMcp(base),/refused/);
 for(const fields of [{probeCount:1},{inverse:'4'.repeat(64)},{proposal:'6'.repeat(64)}]){
  const other={...plan,...fields};
  await assert.rejects(servePoolTrialMcp({...base,plan:other,authority:{claimRehearsal:()=>true}}),/refused/);
  await assert.rejects(openTrialSession(other,epoch,null,{}),/unavailable/);
 }
});

test('a valid deployment claim cannot rescue a denied rehearsal claim',async()=>{
 const input=new PassThrough(),output=new PassThrough();
 const events=[],calls=[];
 const authority={checkOriginal:()=>true,claimDispatch(){events.push('wrong-purpose');return true},
  claimRehearsal(){events.push('rehearsal-denied');return false}};
 const journal={begin(){events.push('begin');return scope},record(s,event){events.push(event)}};
 const adapter={call(name,a){
  calls.push(a.op);
  const echo={...a,exclusive:true};
  if(a.op==='probe')return {...echo,status:'PASS',passed:16,failedAttempts:0};
  return {...echo,ready:true,active:true,settled:true,license:'VERIFIED',ha:plan.ha,
   version:plan.version,build:plan.build,running:plan.baseline,profile:plan.profile};
 }};
 const done=servePoolTrialMcp({input,output,plan,epoch,journal,authority,adapter});
 const session=await openPoolTrialMcp(plan,epoch,{stdin:input,stdout:output});
 try{
  await session.inspect();
  await session.probe('baseline');
  await session.inspect();
  await assert.rejects(session.apply());
  assert.equal(await done,'HOLD');
  assert.deepEqual(events,['begin','rehearsal-denied','CANCELLED']);
  assert.deepEqual(calls,['inspect','probe','inspect']);
 }finally{session.close()}
});
