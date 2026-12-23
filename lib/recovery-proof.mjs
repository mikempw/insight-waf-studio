// Internal lab authority only. The two public keys are pinned before dispatch.
// Neither the browser nor a restored controller may select replacement keys.
import {KeyObject,createPublicKey,verify,createHash} from 'node:crypto';
import {readinessScope} from './rc47-readiness.mjs';

function check(ok){if(!ok)throw Error('Recovery evidence missing or inconsistent')}
function encode(key){
 check(key instanceof KeyObject&&key.type==='public'&&key.asymmetricKeyType==='ed25519');
 return key.export({format:'der',type:'spki'}).toString('base64');
}
export function pins({observer,reviewer}){
 const pair=[encode(observer),encode(reviewer)];
 check(pair[0]!==pair[1]);
 return pair;
}
function authenticate(key,text,signature){
 check(typeof signature==='string'&&/^[a-f0-9]{128}$/.test(signature));
 check(verify(null,Buffer.from(text),createPublicKey({
  key:Buffer.from(key,'base64'),format:'der',type:'spki'
 }),Buffer.from(signature,'hex')));
}
const hash=s=>createHash('sha256').update(s).digest('hex');
export function decision(payload,observerSignature,reviewer,at){
 return JSON.stringify(['rc56-review',hash(payload),observerSignature,reviewer,at,'RECOVERED_FAILURE']);
}
// Trusted controller dependency only. Neither a client nor the subject of
// the recovery may supply the active epoch or its verification key.
export function fenceMessage({scope,target,adapter,challenge},{epoch,since,expires}){
 return JSON.stringify(['rc61/exclusive-recovery',scope,target,adapter,challenge,epoch,since,expires,
  'FORMER_OWNER_FENCED','EXCLUSIVE_WRITER']);
}
export function checkFence(fence,trust,scope,started,now){
 const {epoch,since,expires,signature}=fence;
 const key=encode(trust.publicKey);
 check(typeof epoch==='string'&&/^[0-9a-f]{64}$/.test(epoch)&&trust.activeEpoch===epoch&&
  trust.scope===scope.scope&&trust.target===scope.target&&trust.challenge===scope.challenge&&
  [since,started,now,expires].every(Number.isSafeInteger)&&since>0&&since<=started&&
  started<=now&&now<expires&&expires-since<=30000);
 authenticate(key,fenceMessage(scope,fence),signature);
 return key;
}
function exact(object,names){
 const keys=names.split(' ');
 check(object&&Object.getPrototypeOf(object)===Object.prototype&&Object.keys(object).length===keys.length&&
  keys.every(key=>Object.hasOwn(object,key)));
}
function checkedObservation(plan,row,payload,reviewedAt,now,readFence){
 check(typeof payload==='string'&&payload.length<8192);
 const observation=JSON.parse(payload);
 check(JSON.stringify(observation)===payload);
 exact(observation,'kind scope target adapter challenge started finished first last service ownerFenced exclusive fence');
 const {started,finished,first,last,service,fence}=observation;
 exact(fence,'epoch since expires signature');
 const coordinator=checkFence(fence,readFence(),observation,started,now);
 check(coordinator!==row.observer&&coordinator!==row.reviewerKey&&row.observer!==row.reviewerKey);
 exact(service,'at servicePlan required passed failedAttempts status');
 check(typeof observation.scope==='string'&&typeof row.challenge==='string'&&/^[a-f0-9]{64}$/.test(row.challenge)&&
  row.target===plan.target&&row.author===plan.author&&Number.isSafeInteger(row.held)&&row.held>0);
 check(observation.scope===readinessScope(plan)&&observation.scope===row.scope&&
  observation.challenge===row.challenge&&observation.target===plan.target&&
  observation.adapter===plan.adapter&&observation.ownerFenced===true&&
  observation.kind==='rc56-recovery'&&observation.exclusive===true);
 check([started,finished,reviewedAt,now].every(Number.isSafeInteger)&&
  row.held<=started&&started<finished&&finished<=reviewedAt&&reviewedAt<=now&&now-started<30000);
 for(const [view,at] of [[first,started],[last,finished]]){
  exact(view,"at ready active settled ha version build running profile");
  check(view.at===at&&view.ready===true&&view.active===true&&view.settled===true&&
   view.ha===plan.ha&&view.version===plan.version&&view.build===plan.build&&
   view.running===plan.baseline&&view.profile===plan.profile);
 }
 check(Number.isSafeInteger(service.at)&&service.at>=started&&service.at<=finished&&
  service.servicePlan===plan.servicePlan&&service.required===plan.probeCount&&
  service.passed===plan.probeCount&&service.failedAttempts===0&&service.status==='PASS');
 return coordinator;
}

// These two entry points run in separate authorities. The caller supplies
// local trusted state, never a plan, clock or key selected by the peer.
export function observeRecovery({plan,row,readFence,signer,clock=Date.now},observation){
 const at=clock(),payload=JSON.stringify(observation);
 check(row.state==='QUARANTINED'&&encode(signer.publicKey)===row.observer);
 checkedObservation(plan,row,payload,at,at,readFence);
 return {payload,observerSignature:signer.sign(payload)};
}
export function reviewRecovery({plan,row,readFence,signer,clock=Date.now},receipt,independent){
 check(row.state==='QUARANTINED');
 exact(receipt,'payload observerSignature');
 const {payload,observerSignature}=receipt;
 check(typeof payload==='string'&&payload.length<8192&&encode(signer.publicKey)===row.reviewerKey);
 authenticate(row.observer,payload,observerSignature);
 const reviewedAt=clock();
 checkedObservation(plan,row,payload,reviewedAt,reviewedAt,readFence);
 // Require a separate retained observation of the same evidence.
 check(JSON.stringify(independent)===payload);
 const reviewSignature=signer.sign(decision(payload,observerSignature,row.reviewer,reviewedAt));
 return {payload,observerSignature,reviewedAt,reviewSignature};
}

export function verifyRecovery(plan,row,evidence,now,readFence){
 exact(evidence,'payload observerSignature reviewSignature reviewedAt');
 const {payload,observerSignature,reviewSignature,reviewedAt}=evidence;
 check(typeof payload==='string'&&payload.length<8192);
 authenticate(row.observer,payload,observerSignature);
 const coordinator=checkedObservation(plan,row,payload,reviewedAt,now,readFence);
 authenticate(row.reviewerKey,decision(payload,observerSignature,row.reviewer,reviewedAt),reviewSignature);
 return JSON.stringify({payload,observerSignature,reviewSignature,reviewedAt,coordinator});
}

// Historical signature consistency only. A backup is never a source of
// current trust. Replaying this proof cannot issue a lease or reconcile.
export function inspectRecordedRecovery(row){
 const proof=JSON.parse(row.evidence),plan=JSON.parse(row.plan);
 check(row.author===plan.author&&row.target===plan.target&&row.state==='RECOVERED_FAILURE');
 exact(proof,'payload observerSignature reviewSignature reviewedAt coordinator');
 const {coordinator,...receipt}=proof;
 const publicKey=createPublicKey({key:Buffer.from(coordinator,'base64'),format:'der',type:'spki'});
 const {epoch}=JSON.parse(proof.payload).fence;
 const historical={publicKey,activeEpoch:epoch,scope:row.scope,target:row.target,challenge:row.challenge};
 check(verifyRecovery(plan,row,receipt,row.confirmed,()=>historical)===row.evidence);
}
