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
export function verifyRecovery(plan,row,evidence,now){
 const {payload,observerSignature,reviewSignature,reviewedAt}=evidence;
 check(typeof payload==='string'&&payload.length<8192);
 authenticate(row.observer,payload,observerSignature);
 const observation=JSON.parse(payload);
 const {started,finished,first,last,service}=observation;
 check(observation.scope===readinessScope(plan)&&observation.scope===row.scope&&
  observation.challenge===row.challenge&&observation.target===plan.target&&
  observation.adapter===plan.adapter&&observation.ownerFenced===true&&
  observation.kind==='rc56-recovery'&&observation.exclusive===true);
 check([started,finished,reviewedAt,now].every(Number.isSafeInteger)&&
  row.held<=started&&started<finished&&finished<=reviewedAt&&reviewedAt<=now&&now-started<30000);
 for(const [view,at] of [[first,started],[last,finished]]){
  check(view.at===at&&view.ready===true&&view.active===true&&view.settled===true&&
   view.ha===plan.ha&&view.version===plan.version&&view.build===plan.build&&
   view.running===plan.baseline&&view.profile===plan.profile);
 }
 check(Number.isSafeInteger(service.at)&&service.at>=started&&service.at<=finished&&
  service.servicePlan===plan.servicePlan&&service.required===plan.probeCount&&
  service.passed===plan.probeCount&&service.failedAttempts===0&&service.status==='PASS');
 authenticate(row.reviewerKey,decision(payload,observerSignature,row.reviewer,reviewedAt),reviewSignature);
 return JSON.stringify({payload,observerSignature,reviewSignature,reviewedAt});
}
