// Offline accounting only. Use authenticated private controller receipts and
// independent post-dispatch observations from the same disposable copy.
// "at" is the UTC epoch millisecond of a completed request or observation.
// This does not authenticate its caller or authorize any device operation.
// assessCarrierRecovery({slot,before,provision,after?,restore?,returned?})
//   provision/restore: {grant,response,at,reboot?}
//   reboot: {required,request:{at,action:'REBOOT',result:'REQUESTED',target,boot,config,point}}
//   required: pre-reboot observation with PTY prompt 'REBOOT REQUIRED'.
//   after/returned: final observation. Only the exact 'Active' PTY state
//   counts. Use the complete PTY state, never extract a matching suffix.
// Request identity digests must refer to the pre-reboot copy. The caller
// must independently authenticate the reboot request and the PTY samples.
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {carrierTarget} from './module106-grant.mjs';
import {carrierProfile,carrierFixture} from './module106-provision.mjs';

const fail=()=>{throw Error('CARRIER_RECOVERY_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const time=n=>Number.isSafeInteger(n)&&n>0;
const fields=(obj,list)=>check(Object.getPrototypeOf(obj)===Object.prototype&&
 same(Reflect.ownKeys(obj).sort(),list.split(' ').sort()));
const identity=['boot','config','point'];
const images=['running','saved'];
const health=['ready','configurationLoaded','licensed','provisioned'];
const matches=(a,b,keys)=>keys.every(key=>a[key]===b[key]);
const healthy=state=>health.every(key=>state[key]===true);

function observe(state,baseline,previous,reboot=false){
 const initial=previous===0;
 const withPrompt=!initial||Object.hasOwn(state,'prompt');
 fields(state,'at modules running saved boot config point ready configurationLoaded licensed provisioned'+
  (withPrompt?' prompt':''));
 if(withPrompt)check(typeof state.prompt==='string'&&(!initial||state.prompt==='Active'));
 check(time(state.at)&&state.at>previous&&typeof state.modules==='string'&&
  [...identity,...images].every(k=>digest(state[k]))&&health.every(k=>typeof state[k]==='boolean')&&
  matches(state,baseline,['config','point'])&&(state.boot!==baseline.boot)===reboot);
}

// Both actions submit exactly two opposite level changes. The three
// successful discarded transactions only establish validation coverage.
function expected(slot,reversing){
 const original=slot===1?'asm':'apm';
 const [remove,enable]=reversing?['cgnat',original]:[original,'cgnat'];
 const pair=(a,b)=>hash('modify sys provision '+a+' level none\nmodify sys provision '+b+' level nominal');
 return {result:'OBSERVED',status:'REQUESTED',version:'17.5.1.6',build:'0.0.25',
  prior:remove+',ltm',requested:enable+',ltm',forward:pair(remove,enable),inverse:pair(enable,remove),
  validatedAndDiscarded:3,provisioningVerified:false,rollbackVerified:false,
  productionApproved:false,deploymentEnabled:false};
}

function request(slot,record,pre,reversing){
 fields(record,'grant response at'+(Object.hasOwn(record,'reboot')?' reboot':''));
 const {grant,response,at}=record;
 fields(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture');
 check(time(at)&&at>pre.at&&time(grant.issued)&&same(response,expected(slot,reversing)));
 const {binding}=grant;
 fields(binding,'inventory journalDigest pair');
 check(digest(binding.inventory)&&digest(binding.journalDigest)&&Array.isArray(binding.pair)&&
  binding.pair.length===2&&binding.pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
  binding.pair[0][1]!==binding.pair[1][1]);
 validateTrialGrant('workflow94',grant,binding,at);
 const step=reversing?'carrier-restore':'carrier-provision';
 const ref=carrierTarget(grant,String(slot),step,carrierFixture(grant.moduleTrial,step));
 check(matches(pre,ref,[...identity,...images,'modules'])&&healthy(pre));
 const receipt={grant:hash(JSON.stringify(grant)),status:'REQUESTED',prior:response.prior,
  requested:response.requested,forward:response.forward,inverse:response.inverse,validatedAndDiscarded:3};
 if(Object.hasOwn(record,'reboot')){
  const {required,request}=record.reboot;
  fields(record.reboot,'required request');
  observe(required,pre,at);
  check(required.prompt==='REBOOT REQUIRED'&&required.modules===response.requested&&
   time(request.at)&&request.at>required.at&&same(request,{
    at:request.at,action:'REBOOT',result:'REQUESTED',target:ref.target,
    boot:ref.boot,config:ref.config,point:ref.point
   }));
  receipt.reboot={status:'REQUESTED',requiredAfterMs:required.at-at,requestedAfterMs:request.at-at};
 }
 return receipt;
}

function readback(state,prior,dispatch,firstBoot){
 // Module startup is asynchronous. Report the elapsed time to this sample,
 // not an estimated startup duration. Time alone never proves readiness.
 const {reboot,grant}=dispatch;
 observe(state,prior,reboot?reboot.request.at:dispatch.at,!!reboot);
 if(reboot)check(state.boot!==firstBoot&&grant.references.every(ref=>state.boot!==ref.boot));
 const promptActive=state.prompt==='Active';
 return {elapsedMs:state.at-dispatch.at,profileMatched:state.modules===dispatch.response.requested,
  ...(reboot?{bootChanged:true,afterRebootMs:state.at-reboot.request.at}:{}),
  promptActive,rebootRequired:state.prompt==='REBOOT REQUIRED',
  runningChanged:state.running!==prior.running,healthy:healthy(state)&&promptActive,
  pendingHealth:health.filter(field=>!state[field])};
}

// Optional stages must form a chronological prefix. Never copy inventories,
// target identifiers, raw module lists, health messages or times to output.
export function assessCarrierRecovery(input){
 try{
  check(arguments.length===1);
  const {slot,before,provision,after,restore,returned}=input;
  const n=Reflect.ownKeys(input).length;
  check(n>=3&&n<=6&&(slot===1||slot===2));
  fields(input,['slot','before','provision','after','restore','returned'].slice(0,n).join(' '));
  observe(before,before,0);
  const report={version:'1.07',row:43,slot,disposableCopy:true,profile:carrierProfile,
   status:'REQUESTED',provision:request(slot,provision,before,false),
   provisioningVerified:false,rollbackVerified:false,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
  if(report.provision.reboot)report.status='REBOOT_REQUESTED';
  if(n===3)return report;
  const startup=report.startup=readback(after,before,provision,before.boot);
  if(!startup.profileMatched||!startup.healthy||!startup.runningChanged){
   check(n===4);
   report.status=startup.rebootRequired?'REBOOT_REQUIRED':'STARTUP_UNCONFIRMED';
   return report;
  }
  report.provisioningVerified=true;
  report.status='PROVISIONED';
  if(n===4)return report;
  report.restore=request(slot,restore,after,true);
  check(restore.grant.issued>provision.at&&matches(provision.grant,restore.grant,['code'])&&
   same(provision.grant.references,restore.grant.references)&&same(provision.grant.binding,restore.grant.binding)&&
   report.restore.grant!==report.provision.grant&&report.restore.forward===report.provision.inverse);
  report.status=report.restore.reboot?'RESTORE_REBOOT_REQUESTED':'RESTORE_REQUESTED';
  if(n===5)return report;
  const recovery=report.recovery={...readback(returned,after,restore,before.boot),
   runningMatched:returned.running===before.running,savedMatched:returned.saved===before.saved};
  if(recovery.rebootRequired)report.status='RESTORE_REBOOT_REQUIRED';
  else if(!recovery.profileMatched||!recovery.healthy)report.status='RESTORE_UNCONFIRMED';
  else if(!recovery.runningMatched||!recovery.savedMatched)report.status='RESTORE_DRIFT';
  else{
   report.rollbackVerified=true;
   report.status='RESTORED';
  }
  return report;
 }catch{fail()}
}
