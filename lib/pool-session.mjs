// Private MCP dispatch for one approved lab rehearsal. Only rehearse() should
// hold this capability. The transport must own the pinned lab, compare the
// current fingerprint at mutation time and establish settled reads after loss.
import {types} from 'node:util';
import {claimDispatch} from './execution-journal.mjs';
import {readinessScope} from './rc47-readiness.mjs';

const responseFields={
 probe:['status','required','passed','failedAttempts','servicePlan'],
 inspect:['ready','active','settled','ha','version','build','running','profile'],
 apply:['status'],inverse:['status']
};
function check(ok){
 if(!ok)throw Error('Invalid pool rehearsal request, state or evidence');
}
function exact(args,expected){
 check(args&&typeof args==='object'&&!types.isProxy(args)&&Object.getPrototypeOf(args)===Object.prototype&&
  Reflect.ownKeys(args).length===Object.keys(expected).length&&
  Object.entries(expected).every(([k,v])=>{
   const field=Object.getOwnPropertyDescriptor(args,k);
   return field?.enumerable&&Object.hasOwn(field,'value')&&field.value===v;
  }));
}

export function poolSession(plan,transport,{journal,timeoutMs=120000}={}){
 check(Number.isSafeInteger(timeoutMs)&&timeoutMs>0&&timeoutMs<=120000);
 // Check the original before copying. Spreading can hide non-enumerable
 // fields, evaluate accessors or erase a nonstandard prototype.
 const scope=readinessScope(plan);
 check(scope&&journal);
 const p=Object.freeze({...plan});
 check(['inspect','probe','apply','inverse'].every(k=>typeof transport?.[k]==='function'));
 const inspect=transport.inspect.bind(transport),probe=transport.probe.bind(transport);
 const apply=transport.apply.bind(transport),inverse=transport.inverse.bind(transport);
 // The transport owns device-side cancellation and settlement. A timer
 // cannot cancel an in-flight edit. Seal this session if its result may
 // still arrive, so a late write cannot race a reconciliation read.
 async function bounded(op,invoke,checked){
  const edit=op==='apply'||op==='inverse';
  const limit=edit?timeoutMs:Math.min(30000,timeoutMs);
  const until=performance.now()+limit;
  const control=new AbortController();
  let timer;
  function expired(){
   if(edit)step='closed';
   control.abort();
   throw Error('Transport deadline exceeded');
  }
  try{
   const timeout=new Promise(resolve=>{timer=setTimeout(resolve,limit,null)});
   // Take a copy on delivery, before a synchronous transport can recycle
   // its reply buffer. Only native promises may defer delivery. Resolving a
   // raw object as a promise would invoke its unvalidated "then" accessor.
   const delivery=invoke(control.signal);
   const capture=raw=>({result:checked(raw)});
   const pending=types.isPromise(delivery)?Promise.prototype.then.call(delivery,capture):capture(delivery);
   const value=await Promise.race([pending,timeout]);
   if(value===null||performance.now()>=until)return expired();
   return value.result;
  }catch(error){
   if(edit&&performance.now()>=until)step='closed';
   throw error;
  }finally{clearTimeout(timer)}
 }
 let step='baseline',seq=0,busy=false,confirmed=false,baselineStart;
 function freshBaseline(){
  check(Number.isFinite(baselineStart));
  const elapsed=performance.now()-baselineStart;
  check(elapsed>=0&&elapsed<30000);
 }
 async function call(name,args){
  check(!busy);
  busy=true;
  try{
   const ticket={scope,seq:seq+1};
   const reply={...ticket,target:p.target,adapter:p.adapter};
   // Local transports may omit the envelope. Never overwrite a conflicting
   // identity or sequence with the expected values.
   function checked(result){
    check(result&&typeof result==='object'&&!types.isProxy(result)&&
     Object.getPrototypeOf(result)===Object.prototype);
    const required=responseFields[op];
    check(required.every(key=>Object.hasOwn(result,key)));
    // Only enumerable own data fields are transport evidence. Never discard
    // contradictory metadata or consult a getter for an acknowledgement.
    for(const key of Reflect.ownKeys(result)){
     const field=Object.getOwnPropertyDescriptor(result,key);
     check(field.enumerable&&Object.hasOwn(field,'value')&&
      (required.includes(key)||(Object.hasOwn(reply,key)&&field.value===reply[key])));
    }
    return Object.freeze({...result});
   }
   let op='inspect',extra={};
   if(['baseline','changed','restored'].includes(step)){
    op='probe';
    extra={phase:step};
   }else if(step==='apply'||step==='inverse'){
    op=step;
    extra=op==='apply'?{expected:p.baseline,change:p.proposal}:{expected:p.expected,change:p.inverse};
   }
   check(step!=='closed'&&name==='bigip_lab_pool_'+op);
   exact(args,{...ticket,...extra});
   seq++;
   const current=step;
   step='closed';
   if(op==='probe'){
    // An inspection before the target lock can never prime a later edit.
    // claimDispatch separately enforces ownership and single use.
    if(current==='baseline'&&['STARTED','APPLYING'].includes(journal.history(scope).at(-1)?.event)){
     baselineStart=performance.now();
    }
    // A failed post-change probe still requires a fresh read before recovery.
    if(current==='changed')step='beforeInverse';
    const {status,required,passed,failedAttempts,servicePlan}=await bounded(op,signal=>probe(current,signal),checked);
    check(servicePlan===p.servicePlan&&required===p.probeCount&&
      Number.isSafeInteger(passed)&&passed>=0&&passed<=required&&
      Number.isSafeInteger(failedAttempts)&&failedAttempts>=0);
    const ok=status==='PASS'&&passed===required&&failedAttempts===0;
    if(ok&&current!=='changed')step=current==='baseline'?'beforeApply':'final';
    return {...reply,status:ok?'PASS':'FAIL',required,passed,failedAttempts,servicePlan};
   }
   if(op==='inspect'){
    const {ready,active,settled,ha,version,build,running,profile}=await bounded(op,signal=>inspect(signal),checked);
    check(ready===true&&active===true&&settled===true&&ha===p.ha&&version===p.version&&build===p.build);
    const old=running===p.baseline&&profile===p.profile;
    const edited=running===p.expected&&profile===p.postProfile;
    if(current==='afterApply'){
     check(old||edited);
     step=old?'beforeRestored':confirmed?'changed':'beforeInverse';
    }else if(current==='beforeInverse'){
     check(edited);
     step='inverse';
    }else{
     check(old);
     if(current==='beforeApply')step='apply';
     else if(current==='beforeRestored')step='restored';
     else check(current==='final');
    }
    return {...reply,ready,active,settled,ha,version,build,running,profile};
   }
   // The journal may wait on another connection. Check again after that
   // wait. Never let the forward freshness deadline prevent restoration.
   if(op==='apply')freshBaseline();
   claimDispatch(journal,scope,op);
   if(op==='apply')freshBaseline();
   step=op==='apply'?'afterApply':'beforeRestored';
   confirmed=false;
   const result=await bounded(op,signal=>(op==='apply'?apply:inverse)(extra.expected,extra.change,signal),checked);
   confirmed=result?.status==='CONFIRMED';
   return {...reply,status:confirmed?'CONFIRMED':'UNCONFIRMED'};
  }catch{
   throw Error('Pool rehearsal call unconfirmed');
  }finally{busy=false}
 }
 return Object.freeze({labOnly:true,scope,call});
}
