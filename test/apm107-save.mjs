// The attended supervisor checks the PTY for REBOOT REQUIRED before issuing
// this APM-copy-only permit. Readiness flags alone never establish that condition.
// A separate permit binds the measured running configuration to the
// disposable disk, immediately preceding provisioning receipt and boot.
// No caller-provided paths, object data, original disks or customer targets.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {sha} from '../lib/rc88-saved-config.mjs';
import {saveProgram as supervisedSave} from './routing107-save.mjs';
import {apmTarget} from './module106-grant.mjs';
import {apmCommands,apmFixture} from './module106-provision.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
const check=ok=>{if(!ok)throw Error('APM_PERSIST_SCOPE')};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);

export function saveProgram(ref){
 check(arguments.length===1&&ref?.name==='F5BIGIP1'&&ref.disposableCopy===true&&
  ['asm,ltm','apm,ltm'].includes(ref.modules)&&
  [ref.target,ref.config,ref.point,ref.running,ref.boot,ref.saved].every(hex)&&
  same(Object.keys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target']));
 return supervisedSave(ref);
}
export function saveScope(side,ref,prior){
 check(arguments.length===3&&side==='1'&&hex(prior)&&ref.name==='F5BIGIP'+side);
 return sha(JSON.stringify(['107/save-apm-copy',side,ref,prior,sha(saveProgram(ref))]));
}
export function saveTarget(grant,side,raw,closed,receipt){
 check(side==='1'&&Buffer.isBuffer(raw)&&Number.isSafeInteger(receipt?.at));
 const prior=JSON.parse(raw);
 check(arguments.length===5&&Buffer.isBuffer(closed)&&raw.equals(closed)&&
  raw.equals(Buffer.from(JSON.stringify(prior)))&&grant.apmIssued===prior.issued&&grant.apmRequest===sha(raw));
 const {moduleTrial:ref}=grant;
 const undo=ref.modules!=='apm,ltm';
 const step=undo?'apm-restore':'apm-provision';
 validateTrialGrant('workflow94',prior,grant.binding,receipt.at);
 validateTrialGrant('workflow94',grant,grant.binding,grant.issued);
 check(grant.code===prior.code);
 const from=apmTarget(prior,side,step,apmFixture(prior.moduleTrial,step));
 check(same(grant.references,prior.references)&&grant.issued>receipt.at&&grant.issued-receipt.at<2700000&&
  !['moduleWorker','platformTrial','cleanup','asmIssued','asmRequest'].some(k=>Object.hasOwn(grant,k))&&
  grant.wizardFixture===saveScope(side,ref,grant.apmRequest));
 check(ref.modules===(undo?prior.references[Number(side)-1].modules:'apm,ltm')&&
  ref.running!==from.running&&same(ref,{...from,running:ref.running,modules:ref.modules}));
 const {forward,inverse}=apmCommands(side,step);
 check(Number.isSafeInteger(receipt.at)&&same(receipt.value,{
  result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:from.modules,requested:ref.modules,
  forward:sha(forward.join('\n')),inverse:sha(inverse.join('\n')),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false
 }));
 return ref;
}
export function priorApmRequest(grant,side,root){
 const id=grant.apmRequest,issued=grant.apmIssued;
 check(hex(id)&&side==='1'&&Number.isSafeInteger(issued)&&issued>0);
 const file='/etc/insight-studio/workflow94.'+issued+'.closed';
 const bytes=readFileSync(file);
 const step=grant.moduleTrial.modules==='apm,ltm'?'apm-provision':'apm-restore';
 check(JSON.parse(bytes).issued===issued&&sha(bytes)===id);
 return saveTarget(grant,side,bytes,readFileSync(file),
  JSON.parse(readFileSync(root+'/trial-'+id+'-'+step+side+'-result.json')));
}
