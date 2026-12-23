// Internal diagnostic only. Use server-derived plan fields and authenticated,
// current records from the verifier, approval store and device adapters.
// A scope digest ties records together. It does not authenticate a record.
// Never pass request JSON through this interface or use it to issue tickets.
import {createHash} from 'node:crypto';
import {types} from 'node:util';

const id=v=>typeof v==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,126}$/.test(v);
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const record=v=>v!==null&&typeof v==='object'&&!types.isProxy(v)&&Object.getPrototypeOf(v)===Object.prototype&&
  Reflect.ownKeys(v).every(key=>{
    const field=Object.getOwnPropertyDescriptor(v,key);
    return typeof key==='string'&&field.enumerable&&Object.hasOwn(field,'value');
  });
export {record as plainRecord};
const hashes=['expected','postProfile','profile','baseline','proposal','inverse','servicePlan','adapter'];
const fields=['requestId','author','target','operation','version','build','ha','probeCount',...hashes];

// profile binds provisioning, licensing and network context. baseline covers
// the full running state. servicePlan identifies the required service probes.
export function readinessScope(plan){
  if(!record(plan)||Object.keys(plan).length!==fields.length||
     !fields.every(k=>Object.hasOwn(plan,k))||
     ![plan.requestId,plan.author,plan.target].every(id)||
     plan.operation!=='ltm.pool.modify'||plan.ha!=='Standalone'||
     plan.version!=='17.5.1.6'||plan.build!=='0.0.25'||
     !Number.isSafeInteger(plan.probeCount)||plan.probeCount<1||plan.probeCount>10000||
     plan.expected===plan.baseline||plan.profile===plan.postProfile||!hashes.every(k=>digest(plan[k]))||plan.inverse===plan.proposal)return null;
  return createHash('sha256').update(JSON.stringify(['rc49',...fields.map(k=>plan[k])])).digest('hex');
}

// Partial projections are unsafe here. For instance, an inspection with
// settled=false must not compare equal to a clean baseline.
const receipts={
 offline:'status strict rollback unresolved',
 native:'validationOnly deploymentApproved reviewRequired risk expires state native agreement unchanged rehearsed profile proposal inverse fullBaseline',
 recovery:'method postProfile before applied readback restored partialFailureRestored timeoutReconciled baselineFailures changeFailures restorationFailures serviceAfterApply serviceAfterRestore',
 qualification:'transport independentReview adapter auditReady recoveryReady reviewer',
 approval:'reviewer authorized decision purpose consumed expires',
 service:'target servicePlan status failedAttempts required passed',
 inspection:'target ha active ready settled version build profile baseline',
 reservation:'target adapter epoch exclusive ownersFenced expires'
};
const exact=(obj,keys)=>record(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));

export function evaluateReadiness(plan,evidence,now=Date.now()){
  const blockers=['PRODUCTION_DISABLED'];
  const result={deploymentEnabled:false,blockers};
  const scope=readinessScope(plan);
  if(!scope||!Number.isSafeInteger(now)||now<=0){
    blockers.push('INVALID_SCOPE_OR_CLOCK');
    return result;
  }
  if(!exact(evidence,Object.keys(receipts)))blockers.push('INVALID_EVIDENCE_SET');
  const check=(name,code,predicate,maxAge=600000)=>{
    const source=record(evidence)&&Object.hasOwn(evidence,name)&&evidence[name];
    const r=exact(source,['scope','at',...receipts[name].split(' ')])&&source;
    if(r&&r.scope===scope&&Number.isSafeInteger(r.at)&&r.at>0&&
       r.at<=now&&now-r.at<maxAge&&predicate(r))return r.at;
    blockers.push(code);
    return Infinity;
  };
  const offline=check('offline','STRICT_VERIFICATION_REQUIRED',r=>
    r.status==='PASS'&&r.strict===true&&r.rollback===true&&r.unresolved===0);
  const native=check('native','MCPD_REHEARSAL_REQUIRED',r=>
    r.validationOnly===true&&r.deploymentApproved===false&&r.reviewRequired===false&&
    r.risk==='READY_FOR_REVIEW'&&Number.isSafeInteger(r.expires)&&r.expires>now&&
    r.state==='verified'&&r.native==='NATIVE_PASS'&&r.agreement==='BOTH_PASS'&&
    r.unchanged===true&&r.rehearsed===true&&r.proposal===plan.proposal&&
    r.inverse===plan.inverse&&r.profile===plan.profile&&r.fullBaseline===plan.baseline);
  const recovery=check('recovery','LIVE_RECOVERY_REQUIRED',r=>
    r.method==='live'&&r.before===plan.baseline&&r.applied===plan.expected&&r.postProfile===plan.postProfile&&
    r.applied!==r.before&&r.readback===r.applied&&r.restored===r.before&&
    r.partialFailureRestored===true&&r.timeoutReconciled===true&&
    r.baselineFailures===0&&r.changeFailures===0&&r.restorationFailures===0&&
    r.serviceAfterApply==='PASS'&&r.serviceAfterRestore==='PASS');
  const qualified=check('qualification','MCP_ADAPTER_QUALIFICATION_REQUIRED',r=>
    r.transport==='MCP'&&r.independentReview==='PASS'&&r.adapter===plan.adapter&&
    id(r.reviewer)&&r.reviewer.toLowerCase()!==plan.author.toLowerCase()&&
    r.auditReady===true&&r.recoveryReady===true);
  const approval=check('approval','INDEPENDENT_APPROVAL_REQUIRED',r=>
    r.at>=Math.max(offline,native,recovery,qualified)&&id(r.reviewer)&&
    r.reviewer.toLowerCase()!==plan.author.toLowerCase()&&r.authorized===true&&
    r.decision==='APPROVED'&&r.purpose==='deployment'&&r.consumed===false&&
    Number.isSafeInteger(r.expires)&&r.expires>now);
  const reserved=check('reservation','EXCLUSIVE_WRITER_REQUIRED',r=>
    r.at>=approval&&r.target===plan.target&&r.adapter===plan.adapter&&digest(r.epoch)&&
    r.exclusive===true&&r.ownersFenced===true&&Number.isSafeInteger(r.expires)&&
    r.expires>now&&r.expires-r.at<=300000,30000);
  const service=check('service','FRESH_SERVICE_PROBES_REQUIRED',r=>
    r.at>=reserved&&r.target===plan.target&&r.servicePlan===plan.servicePlan&&
    r.status==='PASS'&&r.failedAttempts===0&&Number.isSafeInteger(r.required)&&r.required===plan.probeCount&&r.passed===r.required,30000);
  check('inspection','FRESH_UNCHANGED_TARGET_REQUIRED',r=>
    r.at>=service&&r.target===plan.target&&r.ha===plan.ha&&r.active===true&&
    r.ready===true&&r.settled===true&&r.version===plan.version&&r.build===plan.build&&
    r.profile===plan.profile&&r.baseline===plan.baseline,30000);
  return result;
}
