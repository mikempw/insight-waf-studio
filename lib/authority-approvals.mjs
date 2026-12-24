// External broker only. The independent provider owns all signing and fencing.
// Returned objects have no write authority, even after successful verification.
import {createHash,randomUUID,verify} from 'node:crypto';
import {broker} from './disposition-broker.mjs';
import {exactFields,incidentReview} from './incident-review.mjs';
import {pinnedRetirementPayload} from './incident-retirement.mjs';
import {verifyReviewProof} from './requalification.mjs';

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(x);
const check=ok=>{if(!ok)throw Error('Independent approval rejected')};
const exact=(x,fields)=>check(exactFields(x,fields.split(' ')));
function signature(key,text,sig){
 check(typeof sig==='string'&&/^[a-f0-9]{128}$/.test(sig)&&
  verify(null,Buffer.from(text),key,Buffer.from(sig,'hex')));
}

export function authorityPayload(request,policy,now){
 exact(request,'observation attestation decidedAt');
 const {challenge,evidence}=request.observation;
 const {keys}=broker(policy);
 return pinnedRetirementPayload(request,{...keys,challenge,evidence,activeEpoch:request.attestation.epoch,
  pair:policy.pair,journalDigest:policy.journalDigest},now);
}

function historical(receipt,policy,keys,now){
 exact(receipt,'policy recordedAt request');
 const {request,recordedAt}=receipt;
 exact(request,'observation attestation decidedAt signature');
 const {signature:sig,...unsigned}=request;
 check(hash(receipt.policy)===hash(policy)&&Number.isSafeInteger(recordedAt)&&recordedAt<=now);
 signature(keys.disposition,authorityPayload(unsigned,policy,recordedAt),sig);
 return request;
}
function validateInterval(epoch,since,expires,receipt,now){
 check(digest(epoch)&&epoch!==receipt.request.attestation.epoch&&[since,expires].every(Number.isSafeInteger)&&
  receipt.recordedAt<since&&since<=now&&now<expires&&expires-since<=300000);
}
function validateWindow(window,receipt,now){
 exact(window,'epoch since expires exclusive formerOwnersFenced independentCustody');
 const {epoch,since,expires,exclusive,formerOwnersFenced,independentCustody}=window;
 check(exclusive===true&&formerOwnersFenced===true&&independentCustody===true);
 validateInterval(epoch,since,expires,receipt,now);
}

// Review carries the serialized RC64 message only. The provider must compare
// controller, adapter and both samples to its own records and current fence.
function reviewScope(message,policy,receipt,now){
 check(typeof message==='string'&&message.length<=4096);
 const parts=JSON.parse(message);
 check(Array.isArray(parts)&&JSON.stringify(parts)===message);
 const [samples,previous,challenge,evidence,started,finished,controller,adapter,epoch,since,expires]=parts.slice(9);
 check(Array.isArray(samples)&&samples.length===2&&samples.every(digest)&&samples[0]!==samples[1]);
 check([previous,evidence,controller,adapter].every(digest)&&uuid(challenge)&&
  challenge!==receipt.request.observation.challenge&&evidence!==receipt.request.observation.evidence&&
  [started,finished].every(Number.isSafeInteger)&&since<=started&&started<finished&&finished<=now&&now-started<60000);
 check(evidence===hash([challenge,policy.inventory,policy.journalDigest,samples,started,finished]));
 validateInterval(epoch,since,expires,receipt,now);
 check(message===JSON.stringify(['rc64/review-only','ltm.pool.modify','17.5.1.6','0.0.25',
  policy.pair,policy.journalDigest,receipt.recordedAt,hash(receipt.request.signature),
  policy.inventory,samples,previous,challenge,evidence,started,finished,controller,adapter,epoch,since,expires,
  policy.coordinator,policy.observer,policy.reviewer,'EXCLUSIVE_WRITER','PRIOR_OWNERS_FENCED',
  'INDEPENDENT_CUSTODY','PRESERVE_BOTH_HOLDS']));
 const binding={controller,adapter,inventory:policy.inventory,journalDigest:policy.journalDigest,
  previousEvidence:previous,challenge,evidence};
 return {finished,binding,epoch,since,expires};
}

export function validateReviewSample(data,policy,receipt,now){
 exact(data,'binding samples started finished');
 const {binding,samples,started,finished}=data;
 requestScope('window',binding,policy,broker(policy).keys,receipt,now);
 check(Array.isArray(samples)&&samples.length===2&&samples.every(digest)&&samples[0]!==samples[1]);
 check([started,finished].every(Number.isSafeInteger)&&receipt.recordedAt<started&&
  started<finished&&finished<=now&&now-started<60000);
 check(binding.evidence===hash([binding.challenge,policy.inventory,policy.journalDigest,samples,started,finished]));
 return true;
}

function requestScope(action,data,policy,keys,receipt,now){
 check(Number.isSafeInteger(now)&&now>0);
 if(action==='preflight'){
  exact(data,'inventory journalDigest pair');
  check(data.inventory===policy.inventory&&data.journalDigest===policy.journalDigest&&hash(data.pair)===hash(policy.pair));
 }else if(action==='attest'){
  exact(data,'observation inventory');
  check(data.inventory===policy.inventory&&
   incidentReview(data.observation,null,null,now).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
 }else if(action==='check'){
  exact(data,'epoch challenge evidence');
  check(digest(data.epoch)&&digest(data.evidence)&&uuid(data.challenge));
 }else if(action==='decide'){
  exact(data,'request payload');
  check(data.payload===authorityPayload(data.request,policy,now));
 }else if(action==='window'){
  exact(data,'controller adapter inventory journalDigest previousEvidence challenge evidence');
  const old=historical(receipt,policy,keys,now);
  check([data.controller,data.adapter,data.previousEvidence,data.evidence].every(digest)&&
   data.inventory===policy.inventory&&data.journalDigest===policy.journalDigest&&uuid(data.challenge)&&
   data.challenge!==old.observation.challenge&&data.evidence!==old.observation.evidence);
 }else if(action==='review'){
  exact(data,'message');
  historical(receipt,policy,keys,now);
  return reviewScope(data.message,policy,receipt,now);
 }else check(false);
}

export async function approved(action,data,policy,provider,clock=Date.now,receipt){
 const {keys}=broker(policy);
 let last=0;
 const tick=()=>{
  const time=clock();
  check(Number.isSafeInteger(time)&&time>0&&time>=last);
  return last=time;
 };
 const start=tick();
 const scope=requestScope(action,data,policy,keys,receipt,start);
 data=structuredClone(data);
 policy=structuredClone(policy);
 receipt=structuredClone(receipt);
 const nonce=action==='preflight'||action==='window'||action==='check'?randomUUID():null;
 const active=async()=>{
  const window=await approved('window',scope.binding,policy,provider,tick,receipt);
  check(window.epoch===scope.epoch&&window.since===scope.since&&window.expires===scope.expires);
 };
 if(action==='review')await active();
 const reply=await provider(action,structuredClone(data),nonce);
 const now=tick();
 requestScope(action,data,policy,keys,receipt,now);
 if(nonce){
  exact(reply,'body at nonce signature');
  const {body,at}=reply;
  check(reply.nonce===nonce&&Number.isSafeInteger(at)&&at>=start&&at<=now&&now-at<=5000);
  if(action==='preflight'){
   check(body==='BOUND');
  }else if(action==='window'){
   validateWindow(body,receipt,now);
   check(body.since<=at);
  }else{
   exact(body,'epoch exclusive ownersFenced independentCustody');
   check(body.epoch===data.epoch&&body.exclusive===true&&body.ownersFenced===true&&body.independentCustody===true);
  }
  signature(keys.coordinator,JSON.stringify(['rc75/lease',action,nonce,hash(policy),hash(data),body,at]),reply.signature);
  return structuredClone(body);
 }
 if(action==='attest'){
  exact(reply,'attestation decidedAt');
  authorityPayload({observation:data.observation,...reply},policy,now);
 }else if(action==='decide'){
  signature(keys.disposition,data.payload,reply);
 }else{
  verifyReviewProof(data.message,keys,reply,scope.finished,now);
  const checked=structuredClone(reply);
  await active();
  requestScope(action,data,policy,keys,receipt,tick());
  return checked;
 }
 return structuredClone(reply);
}

// The independent provider has the complete signed record before answering
// even an initial lease query. Revalidate it at the current time.
export function retainedRetirement(request,policy,now){
 exact(request,'observation attestation decidedAt signature');
 const {signature:sig,...unsigned}=request;
 const payload=authorityPayload(unsigned,policy,now);
 signature(broker(policy).keys.disposition,payload,sig);
 return {request:unsigned,payload};
}

export function retainedReview(message,proof,window,receipt,policy,now){
 const {keys}=broker(policy);
 const scope=requestScope('review',{message},policy,keys,receipt,now);
 validateWindow(window,receipt,now);
 check(window.epoch===scope.epoch&&window.since===scope.since&&window.expires===scope.expires);
 verifyReviewProof(message,keys,proof,scope.finished,now);
 return scope.binding;
}
