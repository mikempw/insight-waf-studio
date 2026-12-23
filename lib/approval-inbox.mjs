// Server-owned only. No HTTP route accepts proposals, actors or receipts.
// Pending reviews are volatile. Restart requires a fresh trusted assessment.
import {readinessScope,plainRecord} from './rc47-readiness.mjs';

function requireCheck(ok,message='No current matching rehearsal review.'){
 if(!ok)throw Error(message);
}
function caller(who,review=false){
 requireCheck(who&&typeof who.user==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,126}$/.test(who.user)&&
  (who.role==='admin'||!review&&who.role==='operator'),'An authorized rehearsal account is required.');
 return who.user;
}
function bodyScope(body){
 requireCheck(plainRecord(body)&&Object.keys(body).length===1&&
  Object.hasOwn(body,'scope')&&typeof body.scope==='string'&&/^[a-f0-9]{64}$/.test(body.scope));
 return body.scope;
}

// Check the receipt itself at both boundaries. A copied scope cannot
// compensate for omitted or contradictory fields in the assessment.
export function matchesAssessment(p,r,scope){
 return r.scope===scope&&r.risk==='READY_FOR_REVIEW'&&
   r.validationOnly===true&&r.deploymentApproved===false&&r.reviewRequired===false&&
   r.state==='verified'&&r.native==='NATIVE_PASS'&&r.agreement==='BOTH_PASS'&&r.rehearsed===true&&
   r.strict===true&&r.rollback===true&&r.unresolved===0&&r.unchanged===true&&
   r.fullBaseline===p.baseline&&
   Object.keys(p).every(key=>Object.hasOwn(r,key)&&r[key]===p[key]);
}

export function createApprovalInbox({journal,clock=Date.now}){
 const entries=new Map();
 let watermark=0;
 function now(){
  const at=clock();
  requireCheck(Number.isSafeInteger(at)&&at>0&&at>=watermark,'Rehearsal clock unavailable.');
  watermark=at;
  for(const [scope,item] of entries)if(at>=item.expires)entries.delete(scope);
  return at;
 }
 function submit(who,plan,receipt){
  const user=caller(who);
  // Spreading first can hide contradictory fields and execute accessors.
  requireCheck(plainRecord(plan)&&plainRecord(receipt));
  const p=Object.freeze({...plan});
  const r=Object.freeze({...receipt});
  const scope=readinessScope(p),at=now();
  requireCheck(scope&&p.author===user&&matchesAssessment(p,r,scope)&&
   Number.isSafeInteger(r.at)&&r.at>0&&r.at<=at&&Number.isSafeInteger(r.expires)&&
   r.at>journal.recoveryBoundary(p.target)&&r.expires>at&&at-r.at<600000,'Verified and current lab evidence is required.');
  requireCheck(entries.size<256&&!entries.has(scope)&&!journal.approval(scope),'Duplicate or unavailable rehearsal review.');
  entries.set(scope,{plan:p,receipt:r,expires:Math.min(r.expires,r.at+600000),decision:'PENDING'});
  return scope;
 }
 function inbox(who){
  const user=caller(who);
  now();
  const items=[];
  for(const [scope,{plan,decision,expires}] of entries){
   if(who.role!=='admin'&&user!==plan.author)continue;
   items.push({scope,plan,decision,expires,canReview:decision==='PENDING'&&who.role==='admin'&&
    user.toLowerCase()!==plan.author.toLowerCase()});
  }
  return {deploymentEnabled:false,items};
 }
 function decide(who,body,decision){
  const user=caller(who,true),scope=bodyScope(body);
  now();
  const entry=entries.get(scope);
  requireCheck(entry?.decision==='PENDING');
  requireCheck(entry.plan.author.toLowerCase()!==user.toLowerCase(),'An independent administrator is required.');
  if(decision==='APPROVED'){
   requireCheck(journal.approve(entry.plan,user,entry.expires,entry.receipt.at)===scope);
  }
  entry.decision=decision;
  return {scope,decision,expires:entry.expires,deploymentEnabled:false};
 }
 function take(who,scope){
  const user=caller(who);
  const at=now(),entry=entries.get(scope);
  requireCheck(entry?.decision==='APPROVED'&&entry.plan.author===user);
  const approval=journal.approval(scope);
  requireCheck(approval?.scope===scope&&approval.purpose==='rehearsal'&&!approval.consumed&&
   approval.at>=entry.receipt.at&&approval.at<=at&&approval.expires===entry.expires&&
   approval.reviewer.toLowerCase()!==user.toLowerCase());
  entry.decision='CLAIMED';
  return {plan:entry.plan,receipt:entry.receipt,journal};
 }
 return Object.freeze({submit,inbox,take,approve:(who,body)=>decide(who,body,'APPROVED'),
  reject:(who,body)=>decide(who,body,'REJECTED')});
}
