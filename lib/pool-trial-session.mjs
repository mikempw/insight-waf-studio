// Controller side of a rehearsal on an already authenticated private peer.
// No general-purpose tool, host selector or deployment capability is exposed.
import {poolSession} from './pool-session.mjs';
import {openPoolTrialMcp} from './rc88-deployment-mcp.mjs';
import {readinessScope} from './rc47-readiness.mjs';
import {priorityDigests} from './pool-priority-adapter.mjs';

const check=ok=>{if(!ok)throw Error('Pool rehearsal unavailable')};

export async function openTrialSession(plan,epoch,peer,journal){
 const scope=readinessScope(plan);
 check(scope&&plan.proposal===priorityDigests.proposal&&plan.inverse===priorityDigests.inverse&&
  plan.probeCount===16&&journal);
 const p=Object.freeze({...plan});
 const client=await openPoolTrialMcp(p,epoch,peer);
 async function bounded(signal,run){
  signal.throwIfAborted();
  const close=()=>client.close();
  signal.addEventListener('abort',close,{once:true});
  try{
   const result=await run();
   signal.throwIfAborted();
   return result;
  }finally{signal.removeEventListener('abort',close)}
 }
 function edit(op,expected,change,signal){
  const apply=op==='apply';
  check(expected===(apply?p.baseline:p.expected)&&change===(apply?p.proposal:p.inverse));
  return bounded(signal,async()=>{
   check(await client[op]()===true);
   return {status:'CONFIRMED'};
  });
 }
 // deploymentSession validates the complete response (including license,
 // profile, epoch, target and readiness) before returning the running digest.
 const transport={
  inspect:signal=>bounded(signal,async()=>{
   const running=await client.inspect();
   check(running===p.baseline||running===p.expected);
   return {running,profile:running===p.baseline?p.profile:p.postProfile,
    ha:p.ha,version:p.version,build:p.build,active:true,ready:true,settled:true};
  }),
  probe:(phase,signal)=>bounded(signal,async()=>{
   if(phase==='baseline')check(await client.inspect()===p.baseline);
   check(await client.probe(phase)===true);
   return {status:'PASS',required:p.probeCount,passed:p.probeCount,
    failedAttempts:0,servicePlan:p.servicePlan};
  }),
  apply:(...args)=>edit('apply',...args),
  inverse:(...args)=>edit('inverse',...args)
 };
 try{
  return Object.freeze({...poolSession(p,transport,{journal}),close:()=>client.close()});
 }catch(error){client.close();throw error}
}
