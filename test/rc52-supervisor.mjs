// The fixed lab supervisor retains the isolated channel and armed inverse.
// Neither a crashed worker nor its replacement can request a retry.
import {fork} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {readinessScope} from '../lib/rc47-readiness.mjs';
export async function crashTrial({plan,receipt,journal},transport,db){
 const scope=readinessScope(plan);
 async function worker(mode){
  const child=fork(new URL('./rc52-worker.mjs',import.meta.url),[],{
   stdio:['ignore','ignore','inherit','ipc'],timeout:120000,killSignal:'SIGKILL'});
  const exited=once(child,'exit');
  const next=async()=>Promise.race([once(child,'message').then(([msg])=>msg),
   exited.then(()=>{throw Error('Controller terminated early')})]);
  try{
   const ready=next();
   child.send({mode,db,plan,receipt});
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
     assert.equal((await transport.apply(...args)).status,'CONFIRMED');
     assert.ok(child.kill('SIGKILL'));
     assert.equal((await exited)[1],'SIGKILL');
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
 // The child is dead and the forward edit was confirmed. Even a broken
 // replacement must not prevent the supervisor checking and restoring it.
 let restartError;
 try{
  await worker('restart');
  assert.equal(journal.pending().find(row=>row.scope===scope)?.state,'QUARANTINED');
 }catch(error){
  restartError=error;
  if(journal.pending().find(row=>row.scope===scope)?.state==='APPLYING')
   journal.record(scope,'QUARANTINED');
 }
 const failures=[];
 if(restartError)failures.push(restartError);
 const matches=async(phase,running,profile)=>{
  const expected={running,profile,ready:true,active:true,settled:true,
   version:plan.version,build:plan.build,ha:plan.ha};
  assert.deepEqual(await transport.inspect(),expected);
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
 await matches('changed',plan.expected,plan.postProfile);
 // Separate attended lab recovery, never an automatic journal unlock.
 assert.equal((await transport.inverse(plan.expected,plan.inverse)).status,'CONFIRMED');
 await matches('restored',plan.baseline,plan.profile);
 if(failures.length===1)throw failures[0];
 if(failures.length)throw new AggregateError(failures,'Supervisor checks failed');
 return {status:'QUARANTINED'};
}
