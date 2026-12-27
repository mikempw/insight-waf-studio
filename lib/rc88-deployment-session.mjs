// Internal capability for a single fenced, controller-authorized deployment.
// The pinned MCP service owns the adapter and the approved material. It must
// enforce the epoch, atomic precondition, single dispatch and settled reads.
// A client deadline alone cannot stop a remote write.
import {randomBytes} from 'node:crypto';
import {types} from 'node:util';
import {plainRecord,readinessScope} from './rc47-readiness.mjs';

function check(ok){
 if(!ok)throw Error('Deployment session state or evidence invalid');
}
function exact(reply,expected){
 check(plainRecord(reply)&&Object.keys(reply).length===Object.keys(expected).length&&
  Object.keys(expected).every(k=>Object.hasOwn(reply,k)&&reply[k]===expected[k]));
}

export function deploymentSession(plan,transport,epoch){return session(plan,transport,epoch,false)}
export function isolatedSession(plan,transport,epoch){return session(plan,transport,epoch,true)}
function session(plan,transport,epoch,isolated){
 const scope=readinessScope(plan);
 check(scope&&typeof epoch==='string'&&/^[a-f0-9]{64}$/.test(epoch));
 const p=Object.freeze({...plan});
 const dispatch=transport?.call;
 check(typeof dispatch==='function');
 const binding={scope,epoch,target:p.target,adapter:p.adapter,requestId:p.requestId,
  session:randomBytes(32).toString('hex')};
 let seq=0,busy=false,closed=false,state='initial',started,inspected;
 const close=()=>{closed=true};
 const fresh=at=>performance.now()-at<30000;

 async function run(fn){
  check(!closed&&!busy);
  busy=true;
  try{
   return await fn();
  }finally{busy=false}
 }
 async function call(op,fields,validate){
  const args=Object.freeze({...binding,seq:++seq,op,...fields});
  const echo={...args,exclusive:true};
  const write=op==='apply'||op==='inverse';
  const limit=write?120000:30000;
  const deadline=performance.now()+limit;
  let timer;
  try{
   const timeout=new Promise(resolve=>{timer=setTimeout(resolve,limit,null)});
   const response=Reflect.apply(dispatch,transport,['bigip_deployment_pool_'+op,args]);
   // Validate direct replies before promise assimilation can read a getter.
   // Keep only a primitive result, never a reference to a transport buffer.
   const capture=raw=>validate(raw,echo);
   const pending=types.isPromise(response)?Promise.prototype.then.call(response,capture):capture(response);
   const result=await Promise.race([pending,timeout]);
   if(result===null||performance.now()>=deadline){
    if(write)close();
    throw Error();
   }
   check(!closed);
   return result;
  }catch{
   if(write&&performance.now()>=deadline)close();
   // Never surface transport details to callers or journal consumers.
   throw Error('Scoped deployment MCP request failed');
  }finally{clearTimeout(timer)}
 }

 async function inspect(...args){
  return run(async()=>{
   check(!args.length);
   const before=state;
   const at=performance.now();
   // An interrupted read invalidates the last write precondition. If a
   // proposal was dispatched, allow explicit reconciliation for recovery.
   const pre=['initial','baseline','measured','armed'].includes(before);
   state=pre?'initial':'reconcile';
   let running;
   try{
    running=await call('inspect',{},(raw,echo)=>{
     check(plainRecord(raw)&&Object.hasOwn(raw,'running')&&(raw.running===p.baseline||raw.running===p.expected));
     exact(raw,{...echo,ready:true,active:true,settled:true,license:isolated?'GUEST_READY':'VERIFIED',
      ha:p.ha,version:p.version,build:p.build,running:raw.running,
      profile:raw.running===p.baseline?p.profile:p.postProfile});
     return raw.running;
    });
   }catch(error){
    if(pre||['inverted','restoring','restored'].includes(before))close();
    throw error;
   }
   inspected=at;
   if(pre){
    if(running!==p.baseline)close();
    else if(before==='measured'||before==='armed')state='armed';
    else{state='baseline';started??=at}
   }else if(before==='restored')close();
   else if(running===p.baseline)state='restoring';
   else if(before==='inverted'||before==='restoring')close();
   else state=before==='applied'||before==='changed'?'changed':'recoverable';
   return running;
  });
 }

 async function probe(...args){
  return run(async()=>{
   const phase=args[0];
   check(args.length===1&&(
    (phase==='baseline'&&state==='baseline')||
    (phase==='changed'&&state==='changed')||
    (phase==='restored'&&state==='restoring')));
   state='reconcile';
   try{
    const result=await call('probe',{phase,servicePlan:p.servicePlan,required:p.probeCount},(raw,echo)=>{
     exact(raw,{...echo,status:'PASS',passed:p.probeCount,failedAttempts:0});
     return true;
    });
    if(phase==='baseline')state='measured';
    if(phase==='restored')state='restored';
    return result;
   }catch(error){
    if(phase!=='changed')close();
    throw error;
   }
  });
 }

 async function edit(op,args){
  return run(async()=>{
   const forward=op==='apply';
   check(!args.length&&(forward?state==='armed'&&fresh(started):
    (state==='changed'||state==='recoverable')&&fresh(inspected)));
   // Consume the write before dispatch. An ambiguous acknowledgement
   // permits a settled reconciliation read, never a second attempt.
   state=forward?'reconcile':'inverted';
   const result=await call(op,forward?{expected:p.baseline,change:p.proposal}:
    {expected:p.expected,change:p.inverse},(raw,echo)=>{
     exact(raw,{...echo,status:'CONFIRMED'});
     return true;
    });
   if(forward)state='applied';
   return result;
  });
 }
 return Object.freeze({scope,epoch,inspect,probe,apply:(...args)=>edit('apply',args),
  inverse:(...args)=>edit('inverse',args),close});
}
