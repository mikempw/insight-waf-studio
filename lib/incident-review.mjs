// Diagnostic only. Independent control and review keys must arrive from
// trusted inventory, never from the observations or the MCP client.
import {verify} from 'node:crypto';
import {pins} from './recovery-proof.mjs';

const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(x);
// Allow only declared JSON data fields. Reading a getter or silently dropping
// an unknown field during cloning can change the meaning of an observed hold.
export function exactFields(value,fields){
 return !!value&&Object.getPrototypeOf(value)===Object.prototype&&
  Reflect.ownKeys(value).length===fields.length&&fields.every(name=>{
   const field=Object.getOwnPropertyDescriptor(value,name);
   return field?.enumerable&&Object.hasOwn(field,'value');
  });
}
const baseline=['result','purpose','matchedDevices','quarantines','configuredObjects','runtimeObjects',
 'unchanged','historicalRecoveryVerified','deploymentEnabled','reentryAuthorized','exclusiveWriterProven',
 'challenge','evidence','started','finished'];
const grant=['epoch','since','expires','reviewedAt','fenceSignature','reviewSignature'];
export function baselineFields(o){
 if(exactFields(o,baseline))return true;
 // The RC.58 and RC.61 reports include a prior diagnostic. It can only
 // describe the original hold, never a positive authorization.
 const archived=exactFields(o,[...baseline,'decision','historicalBaselineMatched','source']);
 if(archived){
  if(o.historicalBaselineMatched!==true||o.source!=='rc58')return false;
 }else if(!exactFields(o,[...baseline,'decision']))return false;
 const d=o.decision;
 return exactFields(d,['status','reason','historicalRecoveryVerified','reentryAuthorized','deploymentEnabled'])&&
  d.status==='HOLD'&&d.reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED'&&
  d.historicalRecoveryVerified===false&&d.reentryAuthorized===false&&d.deploymentEnabled===false;
}
export const grantFields=a=>exactFields(a,grant);
function signed(key,body,signature){
 return typeof signature==='string'&&/^[a-f0-9]{128}$/.test(signature)&&
  verify(null,Buffer.from(JSON.stringify(body)),key,Buffer.from(signature,'hex'));
}
export function incidentReview(observation,trust,attestation,now=Date.now()){
 const report=reason=>({status:reason?'HOLD':'REVIEWABLE',reason,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 try{
  if(!baselineFields(observation))return report('INVALID_BASELINE');
  const o={...observation};
  if(o.result!=='OBSERVED'||o.purpose!=='empty-lab-baseline'||o.matchedDevices!==2||
    o.quarantines!==2||o.configuredObjects!==0||o.runtimeObjects!==0||o.unchanged!==true||
    o.historicalRecoveryVerified!==false||o.deploymentEnabled!==false||o.reentryAuthorized!==false||
    o.exclusiveWriterProven!==false||!hash(o.evidence)||!uuid(o.challenge))return report('INVALID_BASELINE');
  if(![o.started,o.finished,now].every(Number.isSafeInteger)||o.started<=0||
    o.finished<=o.started||now<o.finished||now-o.started>=60000)return report('STALE_BASELINE');
  if(!trust||!attestation)return report('INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
  if(!grantFields(attestation))return report('INVALID_ATTESTATION');
  const {observer,reviewer}=trust;
  pins({observer,reviewer});
  const {epoch,since,expires,reviewedAt,fenceSignature,reviewSignature}=attestation;
  if(!hash(epoch)||epoch!==trust.activeEpoch||o.challenge!==trust.challenge||
    o.evidence!==trust.evidence||![since,expires,reviewedAt].every(Number.isSafeInteger)||
    since<=0||since>o.started||expires<=now||expires-since>300000||
    reviewedAt<o.finished||reviewedAt>now)return report('FENCE_OR_SCOPE_MISMATCH');
  const fence=['rc58/exclusive-pair',o.challenge,o.evidence,o.started,o.finished,epoch,since,expires];
  if(!signed(observer,fence,fenceSignature))return report('INVALID_FENCE');
  if(!signed(reviewer,['rc58/review-empty-pair',fence,fenceSignature,reviewedAt,
    'PRESERVE_BOTH_FAILURES'],reviewSignature))return report('INVALID_REVIEW');
  return report(null);
 }catch{return report('UNTRUSTED_ATTESTATION')}
}
