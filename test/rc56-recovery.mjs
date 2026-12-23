// Test principals only. No key material leaves this process.
import {generateKeyPairSync,sign} from 'node:crypto';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {decision,checkFence,fenceMessage} from '../lib/recovery-proof.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import assert from 'node:assert/strict';

export function syntheticFence(){
 const key=generateKeyPairSync('ed25519');
 let active;
 return {
  readFence:()=>active,
  issueFence(context,since){
   const epoch='d'.repeat(64);
   active={publicKey:key.publicKey,activeEpoch:epoch,scope:context.scope,target:context.target,challenge:context.challenge};
   const lease={epoch,since,expires:since+20000};
   return {...lease,signature:sign(null,Buffer.from(fenceMessage(context,lease)),key.privateKey).toString('hex')};
  }
 };
}
export function fixtures(){
 const observer=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const signature=(text,key)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');
 return {
  ...syntheticFence(),
  recoveryKeys:{observer:observer.publicKey,reviewer:reviewer.publicKey},
  attest(observation,identity,reviewedAt){
   const payload=JSON.stringify(observation);
   const observerSignature=signature(payload,observer);
   const reviewSignature=signature(decision(payload,observerSignature,identity,reviewedAt),reviewer);
   return {payload,observerSignature,reviewedAt,reviewSignature};
  }
 };
}

// Invoked only after crashTrial confirmed child death, restart refusal and
// supervisor recovery. The lab reservation is retained through teardown.
export async function confirmRecovery(plan,db,authority,inspect,probe){
 const {readFence,issueFence}=authority;
 assert.ok(readFence&&issueFence,'Independent recovery coordinator required');
 const journal=openJournal(db,{readFence});
 try{
  const scope=readinessScope(plan);
  assert.deepEqual(journal.recoveryPlan(scope),plan);
  const {challenge}=journal.recoveryChallenge(scope);
  const started=Date.now();
  const context={scope,target:plan.target,challenge,adapter:plan.adapter};
  const fence=issueFence(context,started);
  checkFence(fence,readFence(),context,started,Date.now());
  const first={...await inspect(),at:started};
  const service={...await probe(),at:Date.now()};
  const last=await inspect();
  const finished=Date.now();
  checkFence(fence,readFence(),context,started,finished);
  const observation={kind:'rc56-recovery',scope,target:plan.target,adapter:plan.adapter,
   challenge,fence,started,finished,ownerFenced:true,exclusive:true,first,service,last:{...last,at:finished}};
  const proof=authority.attest(observation,'fixture-reviewer',Date.now());
  const outcome=journal.reconcile(plan,proof);
  assert.equal(outcome.status,'RECOVERED_FAILURE');
  assert.equal(journal.pending().some(item=>item.target===plan.target),false);
  assert.throws(()=>journal.reconcile(plan,proof));
  assert.throws(()=>journal.begin(plan));
  return outcome;
 }finally{journal.close()}
}
