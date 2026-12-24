// Run only on independently retained, private approval records. A matching
// record alone cannot establish a current fence or authorize a lease reply.
import {isDeepStrictEqual} from 'node:util';
import {exactFields} from './incident-review.mjs';
import {retainedRetirement,retainedReview} from './authority-approvals.mjs';

const check=ok=>{if(!ok)throw Error('Independent evidence mismatch')};
function match(actual,expected){
 check(exactFields(actual,Object.keys(expected))&&isDeepStrictEqual(actual,expected));
}

export function validateEvidence(action,data,policy,record,now){
 check(Number.isSafeInteger(now)&&now>0);
 if(action==='attest'||action==='check'||action==='decide'){
  check(exactFields(record,['kind','request'])&&record.kind==='retirement');
  const intent=retainedRetirement(record.request,policy,now);
  const {observation,attestation,decidedAt}=intent.request;
  if(action==='attest'){
   match(data,{observation,inventory:policy.inventory});
   return structuredClone({attestation,decidedAt});
  }
  if(action==='decide'){
   match(data,intent);
   return record.request.signature;
  }
  const {challenge,evidence}=observation;
  const {epoch}=attestation;
  match(data,{epoch,challenge,evidence});
  return {epoch,exclusive:true,ownersFenced:true,independentCustody:true};
 }
 check(action==='review'||action==='window');
 check(exactFields(record,['kind','receipt','binding','window','message','proof'])&&record.kind==='review');
 const {receipt,binding,window,message,proof}=record;
 const expected=retainedReview(message,proof,window,receipt,policy,now);
 match(binding,expected);
 if(action==='window'){
  match(data,expected);
  return structuredClone(window);
 }
 match(data,{message});
 return structuredClone(proof);
}
