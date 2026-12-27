// Internal service component for the one reviewed LTM priority experiment.
// The host owns the authenticated device channel and service probe. No command,
// address or credential comes from a tool argument. The device transaction must
// check the fence and both preconditions atomically at commit, never read/write
// in separate unlocked calls.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {plainRecord,readinessScope} from './rc47-readiness.mjs';

const digest=text=>createHash('sha256').update(text).digest('hex');
const hash=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const check=value=>{if(!value)throw Error('Priority adapter refused operation')};
const exact=(a,b)=>check(plainRecord(a)&&isDeepStrictEqual(a,b));

// The strings are also compared with both existing MCPD trial suites in tests.
// Other members, partitions and priority changes need separate qualification.
const command=n=>'modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group '+n+' } }';
const forward=command(15),inverse=command(5);
export const priorityDigests=Object.freeze({proposal:digest(forward),inverse:digest(inverse)});

export function priorityAdapter(plan,epoch,expires,device){
 return adapter(plan,epoch,expires,device,false);
}
// Isolated lab transport attests to serial execution and the guest readiness
// flag only. These facts cannot satisfy the deployment wire protocol.
export function isolatedPriorityAdapter(plan,epoch,expires,device){
 return adapter(plan,epoch,expires,device,true);
}
function adapter(plan,epoch,expires,device,isolated){
 const scope=readinessScope(plan);
 check(scope&&hash(epoch)&&Number.isSafeInteger(expires)&&expires>Date.now());
 const p=Object.freeze({...plan});
 check(p.proposal===priorityDigests.proposal&&p.inverse===priorityDigests.inverse&&p.probeCount===16);
 check(device&&['inspect','probe','commitIfCurrent'].every(k=>typeof device[k]==='function'));
 const fixed=Object.freeze({scope,epoch,expires,adapter:p.adapter,target:p.target,requestId:p.requestId});
 let seq=0,session,phase='start',busy=false,previous=Date.now(),closed=false;
 function fence(){
  const now=Date.now();
  check(!closed&&now>=previous&&now<expires);
  previous=now;
 }
 function fields(op,a){
  if(op==='inspect')return {};
  if(op==='apply')return {expected:p.baseline,change:p.proposal};
  if(op==='inverse')return {expected:p.expected,change:p.inverse};
  check(op==='probe'&&['baseline','changed','restored'].includes(a.phase));
  return {phase:a.phase,required:p.probeCount,servicePlan:p.servicePlan};
 }
 async function call(name,args){
  check(!busy&&!closed);
  busy=true;
  let reconcile=false;
  try{
   fence();
   check(plainRecord(args)&&hash(args.session)&&typeof args.op==='string');
   const op=args.op;
   session??=args.session;
   check(name==='bigip_deployment_pool_'+op);
   const binding={scope,epoch,adapter:p.adapter,target:p.target,requestId:p.requestId,session,seq:++seq,op};
   const expected={...binding,...fields(op,args)};
   exact(args,expected);
   const request=Object.freeze({...fixed,session,seq,op});
   const echo={...expected,exclusive:true};
   if(op==='inspect'){
    const data=await device.inspect(request);
    fence();
    check(plainRecord(data)&&(data.running===p.baseline||data.running===p.expected));
    const before=data.running===p.baseline;
    const facts={active:true,settled:true,ready:true,license:isolated?'GUEST_READY':'VERIFIED',ha:p.ha,
     version:p.version,build:p.build,running:data.running,profile:before?p.profile:p.postProfile};
    exact(data,{...request,exclusive:true,priority:before?5:15,...facts});
    if(phase==='start'&&before)phase='baseline';
    else if(phase==='measured'&&before)phase='armed';
    else if(phase==='dispatched')phase=before?'unchanged':'observed';
    else if(phase==='confirmed')phase=before?'unchanged':'changed';
    // After a refused dispatch the controller records RESTORING, then
    // confirms the untouched baseline again without issuing an inverse.
    else if(phase==='unchanged'&&before)phase='restoring';
    else if(phase==='observed'&&!before)phase='undoable';
    else if(phase==='inverted'&&before)phase='restoring';
    else if(phase==='restored'&&before)phase='done';
    else throw Error();
    return {...echo,...facts};
   }
   if(op==='probe'){
    const action=expected.phase;
    check(phase===({baseline:'baseline',changed:'changed',restored:'restoring'})[action]);
    const query=Object.freeze({...request,phase:action,required:16,servicePlan:p.servicePlan});
    phase=action==='changed'?'observed':'pending';
    reconcile=action==='changed';
    const result=await device.probe(query);
    fence();
    // Exactly sixteen independent HTTP responses, including failed attempts.
    exact(result,{...query,exclusive:true,responses:(action==='changed'?'B':'A').repeat(16),failedAttempts:0});
    if(action==='baseline')phase='measured';
    if(action==='restored')phase='restored';
    return {...echo,status:'PASS',passed:16,failedAttempts:0};
   }
   const applying=op==='apply';
   check(phase===(applying?'armed':'undoable'));
   // Consume the attempt before entering the transport. Even an unconfirmed
   // forward change must be reconciled by two settled reads before recovery.
   phase=applying?'dispatched':'inverted';
   reconcile=true;
   const tx=Object.freeze({...request,before:expected.expected,after:applying?p.expected:p.baseline,
    profile:applying?p.profile:p.postProfile,postProfile:applying?p.postProfile:p.profile,
    command:applying?forward:inverse,digest:expected.change});
   const receipt=await device.commitIfCurrent(tx);
   fence();
   exact(receipt,{...request,exclusive:true,...(isolated?{serialized:true}:{atomic:true}),settled:true,before:tx.before,
    after:tx.after,profile:tx.profile,postProfile:tx.postProfile,digest:tx.digest,status:'CONFIRMED'});
   if(applying)phase='confirmed';
   return {...echo,status:'CONFIRMED'};
  }catch{
   if(!reconcile)closed=true;
   throw Error('Priority adapter operation unconfirmed');
  }finally{busy=false}
 }
 return Object.freeze({call});
}
