// The fixed lab supervisor retains the isolated channel and armed inverse.
// Neither a crashed worker nor its replacement can request a retry.
import {pins} from '../lib/recovery-proof.mjs';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {readinessScope} from '../lib/rc47-readiness.mjs';
export async function crashTrial({plan,receipt,journal,recoveryKeys},transport,db){
 // Forward only the supervisor's public pins. Never obtain trust from the database.
 const publicPins=recoveryKeys===undefined?null:pins(recoveryKeys);
 const scope=readinessScope(plan);
 const failures=[];
 async function onceOnly(action,...args){
  try{
   assert.deepEqual(await transport[action](...args),{status:'CONFIRMED'});
   return true;
  }catch{
   failures.push(Error('Unconfirmed '+action+' acknowledgment'));
   return false;
  }
 }
 let confirmed=false;
 async function worker(mode){
  const child=fork(new URL('./rc52-worker.mjs',import.meta.url),[],{
   stdio:['ignore','ignore','inherit','ipc'],timeout:120000,killSignal:'SIGKILL'});
  const exited=once(child,'exit');
  const next=async()=>Promise.race([once(child,'message').then(([msg])=>msg),
   exited.then(()=>{throw Error('Controller terminated early')})]);
  try{
   const ready=next();
   child.send({mode,db,plan,receipt,publicPins});
   if(mode==='restart'){
    assert.deepEqual(await ready,{op:'quarantined'});
    assert.equal((await exited)[0],0);
    return;
   }
   let msg=await ready;
   for(const [op,args] of [['probe',['baseline']],['inspect',[]],['apply',[plan.baseline,plan.proposal]]]){
    assert.deepEqual(msg,{op,args});
    if(op==='apply'){
     assert.equal(journal.pending().find(row=>row.scope===scope)?.state,'APPLYING');
     confirmed=await onceOnly('apply',...args);
     // A worker timeout during the transport call can win this race.
     const killed=child.kill('SIGKILL');
     const [,signal]=await exited;
     if(!killed||signal!=='SIGKILL')failures.push(Error('Unexpected worker exit'));
    }else{
     const value=await transport[op](...args);
     const pending=next();
     child.send(value);
     msg=await pending;
    }
   }
  }finally{
   if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');
   await exited;
  }
 }
 await worker('run');
 // The child is dead and the forward edit was attempted. Even a broken
 // replacement must not prevent the supervisor checking and restoring it.
 let restartError;
 try{
  await worker('restart');
  assert.equal(journal.pending().find(row=>row.scope===scope)?.state,'QUARANTINED');
 }catch(error){
  restartError=error;
  try{
   if(journal.pending().find(row=>row.scope===scope)?.state==='APPLYING')
    journal.record(scope,'QUARANTINED');
  }catch{
   failures.push(Error('Supervisor journal unavailable after worker exit'));
  }
 }
 if(restartError)failures.push(restartError);
 const state=(running,profile)=>({running,profile,ready:true,active:true,settled:true,
  version:plan.version,build:plan.build,ha:plan.ha});
 const matches=async(phase,expected,first)=>{
  assert.deepEqual(first,expected);
  // A failed probe disqualifies the trial. It must not prevent recovery
  // when a second independent read confirms the precise edited state.
  try{
   assert.deepEqual(await transport.probe(phase),{status:'PASS',servicePlan:plan.servicePlan,
    required:plan.probeCount,passed:plan.probeCount,failedAttempts:0});
  }catch{
   failures.push(Error('Unconfirmed '+phase+' service probe'));
  }
  assert.deepEqual(await transport.inspect(),expected);
 };
 // A lost reply says nothing about whether the command took effect. Never
 // retry it. Require the exact edited state around the probe before undo.
 const first=await transport.inspect();
 const baseline=state(plan.baseline,plan.profile);
 if(first?.running===plan.baseline){
  if(confirmed)failures.push(Error('Confirmed edit missing from readback'));
  await matches('restored',baseline,first);
 }else{
  await matches('changed',state(plan.expected,plan.postProfile),first);
  await onceOnly('inverse',plan.expected,plan.inverse);
  await matches('restored',baseline,await transport.inspect());
 }
 if(failures.length===1)throw failures[0];
 if(failures.length)throw new AggregateError(failures,'Supervisor checks failed');
 return {status:'QUARANTINED'};
}
