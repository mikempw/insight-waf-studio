// Entirely synthetic captures. No appliance, controller or credential access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {hash} from '../lib/live-verify.mjs';
import {carrierScope} from './module106-grant.mjs';
import {carrierFixture} from './module106-provision.mjs';
import {assessCarrierRecovery as assess} from './carrier107-recovery.mjs';

const start=1798545600000;
function sample(slot=1,rebootForward=false,rebootInverse=false){
 const side=String(slot);
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('t'+i),boot:hash('b'+i),config:hash('c'+i),
  point:hash('p'+i),saved:hash('s'+i),running:hash('r'+i)
 }));
 const orig=references[slot-1];
 const binding={inventory:hash('inv'),journalDigest:hash('journal'),pair:references.map(r=>[r.target,hash(r.name)])};
 const before={at:start,modules:orig.modules,running:hash('running'),saved:orig.saved,boot:hash('boot'),
  config:hash('config'),point:hash('point'),ready:true,configurationLoaded:true,licensed:true,provisioned:true};
 const after={...before,at:start+300000,modules:'cgnat,ltm',running:hash('new running'),saved:hash('new saved'),
  prompt:'Active',boot:rebootForward?hash('second boot'):before.boot};
 const returned={...before,at:start+900000,prompt:'Active',boot:rebootInverse?hash('third boot'):after.boot};
 function record(pre,post,step){
  const moduleTrial={name:orig.name,target:orig.target,disposableCopy:true};
  for(const key of ['modules','boot','point','config','running','saved'])moduleTrial[key]=pre[key];
  const grant={scope:'workflow94',schema:1,issued:pre.at+1,expires:pre.at+1200000,disposableCopies:false,
   service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code:hash('trial'),
   binding:structuredClone(binding),references:structuredClone(references),moduleTrial,
   wizardFixture:carrierScope(side,step,moduleTrial,carrierFixture(moduleTrial,step))};
  const batch=(a,b)=>hash(['modify sys provision '+a.modules.split(',')[0]+' level none',
   'modify sys provision '+b.modules.split(',')[0]+' level nominal'].join('\n'));
  const response={version:'17.5.1.6',build:'0.0.25',result:'OBSERVED',status:'REQUESTED',
   prior:pre.modules,requested:post.modules,forward:batch(pre,post),inverse:batch(post,pre),
   validatedAndDiscarded:3,productionApproved:false,deploymentEnabled:false,provisioningVerified:false,rollbackVerified:false};
  const result={grant,response,at:pre.at+60000};
  if(post.boot!==pre.boot){
   result.reboot={required:{...post,boot:pre.boot,at:pre.at+70000,prompt:'REBOOT REQUIRED'},
    request:{at:pre.at+80000,action:'REBOOT',result:'REQUESTED',target:orig.target,
     boot:pre.boot,config:pre.config,point:pre.point}};
  }
  return result;
 }
 return {slot,before,provision:record(before,after,'carrier-provision'),after,
  restore:record(after,returned,'carrier-restore'),returned};
}
const rejects=s=>assert.throws(()=>assess(s),{message:'CARRIER_RECOVERY_UNCONFIRMED'});
for(const slot of [1,2]){
 test('slot '+slot+' only asks for the inverse after a healthy, changed post-image and requires exact return',()=>{
  const input=sample(slot);
  const {before,after,returned,provision,restore}=input;
  const partial={slot,before,provision};
  for(const [add,status,proven,rolled] of [
   [{},'REQUESTED',false,false],[{after},'PROVISIONED',true,false],
   [{restore},'RESTORE_REQUESTED',true,false],[{returned},'RESTORED',true,true]
  ]){
   const report=assess(Object.assign(partial,add));
   assert.deepEqual([report.status,report.provisioningVerified,report.rollbackVerified],[status,proven,rolled]);
   assert.equal(report.trafficVerified||report.deploymentEnabled||report.productionApproved,false);
  }
  const report=assess(input);
  assert.equal(report.provision.status,'REQUESTED');
  assert.equal(report.restore.status,'REQUESTED');
  assert.equal(report.startup.elapsedMs,240000);
  assert.equal(report.recovery.elapsedMs,540000);
  assert.equal(report.provision.inverse,report.restore.forward);
  const json=JSON.stringify(report);
  for(const privateData of [start,...['running','saved','boot','config','point'].flatMap(k=>[before[k],after[k]]),
   provision.grant.moduleTrial.target,provision.grant.binding.inventory,provision.grant.wizardFixture,'F5BIGIP'])
   assert.ok(!json.includes(privateData));
 });
}

test('a delayed or unhealthy post-image is inconclusive regardless of how much time has elapsed',()=>{
 for(const stage of ['after','returned'])for(const field of ['ready','configurationLoaded','licensed','provisioned','modules']){
  const s=sample();
  if(stage==='after'){delete s.restore;delete s.returned}
  s[stage].at+=1200000;
  s[stage][field]=field==='modules'?'unknown private profile':false;
  const report=assess(s);
  assert.equal(report.status,stage==='after'?'STARTUP_UNCONFIRMED':'RESTORE_UNCONFIRMED');
  assert.equal(report.provisioningVerified,stage==='returned');
  assert.equal(report.rollbackVerified,false);
  assert.doesNotMatch(JSON.stringify(report),/unknown private profile/);
  if(field!=='modules')assert.deepEqual((report.recovery??report.startup).pendingHealth,[field]);
 }
 const {slot,before,provision,after}=sample();
 after.running=before.running;
 assert.equal(assess({slot,before,provision,after}).status,'STARTUP_UNCONFIRMED');
});

test('running or saved drift on a healthy original profile blocks verified reversal',()=>{
 for(const key of ['running','saved']){
  const s=sample(2);
  s.returned[key]=hash('drift');
  const result=assess(s);
  assert.equal(result.status,'RESTORE_DRIFT');
  assert.equal(result.recovery[key+'Matched'],false);
  assert.equal(result.rollbackVerified,false);
 }
});

test('missing stages, stale observations, wrong copy, broken continuity or grant substitution fail closed',()=>{
 for(const change of [
  s=>s.slot=2,s=>s.outside=true,s=>delete s.restore,s=>delete s.after,s=>s.before.ready=false,
  s=>s.before.saved=hash('other'),s=>s.after.running=hash('other'),s=>s.after.licensed=1,
  s=>s.provision.at=s.before.at,s=>s.after.at=s.provision.at,s=>s.restore.at=s.after.at,
  s=>s.returned.at=s.restore.at,s=>s.returned.at=Infinity,s=>s.restore.grant.issued=s.provision.at,
  s=>s.restore.grant.references[1].running=hash('other'),s=>s.restore.grant.code=hash('other'),
  s=>s.restore.grant.binding.inventory=hash('other'),s=>s.restore=sample(2).restore,
  ...['before','after','returned'].flatMap(stage=>['boot','config','point'].map(key=>s=>s[stage][key]=hash('other')))
 ]){
  const s=sample();
  change(s);
  rejects(s);
 }
});

test('both requests must be exact, scoped to the intended copy and active within their own grants',()=>{
 for(const stage of ['provision','restore'])for(const change of [
  d=>d.at=d.grant.expires,d=>d.grant.issued=d.at+1,d=>d.grant.wizardFixture=hash('other'),
  d=>d.grant.moduleTrial.disposableCopy=false,d=>d.grant.deploymentEnabled=true,
  d=>d.grant.binding.pair.reverse().pop(),d=>d.grant.moduleTrial.target=hash('other'),
  d=>d.response.status='RESTORED',d=>d.response.productionApproved=true,d=>d.response.validatedAndDiscarded=2,
  d=>d.response.rollbackVerified=true,d=>d.response.provisioningVerified=true,d=>d.response.version='21.1',
  d=>d.response.requested='ltm',d=>d.response.forward=d.response.inverse,d=>d.response.extra='private'
 ]){
  const s=sample();
  change(s[stage]);
  rejects(s);
 }
});

test('active PTY is mandatory even when every health flag says yes',()=>{
 const {slot,before,provision,after}=sample();
 for(const prompt of ['REBOOT REQUIRED','ModuleNotLicensed::Active','Active::REBOOT REQUIRED','','Active ']){
  const result=assess({slot,before,provision,after:{...after,prompt}});
  assert.equal(result.provisioningVerified,false);
  assert.equal(result.startup.healthy,false);
  assert.equal(result.status,prompt==='REBOOT REQUIRED'?'REBOOT_REQUIRED':'STARTUP_UNCONFIRMED');
  const s=sample();
  s.returned.prompt=prompt;
  assert.equal(assess(s).rollbackVerified,false);
 }
 const s=sample();
 delete s.after.prompt;
 rejects(s);
 s.after.prompt='Active';
 delete s.returned.prompt;
 rejects(s);
});

test('only scoped, explicit reboot evidence allows a fresh boot on either leg',()=>{
 for(const side of [1,2])for(const [forward,inverse] of [[true,false],[false,true],[true,true]]){
  const s=sample(side,forward,inverse);
  const report=assess(s);
  assert.equal(report.status,'RESTORED');
  assert.equal(report.startup.bootChanged,forward||undefined);
  assert.equal(report.recovery.bootChanged,inverse||undefined);
  if(forward)assert.equal(report.startup.afterRebootMs,220000);
  if(inverse)assert.equal(report.recovery.afterRebootMs,520000);
  for(const digest of [s.before.boot,s.after.boot,s.returned.boot,s.before.config,
   s.before.point,s.provision.grant.moduleTrial.target])assert.ok(!JSON.stringify(report).includes(digest));
 }
});

test('pending reboot, inactive prompt or a service still starting can never prove startup or recovery',()=>{
 for(const inverse of [false,true]){
  const s=sample(1,true,true);
  const state=inverse?'returned':'after',key=inverse?'rollbackVerified':'provisioningVerified';
  if(!inverse){delete s.restore;delete s.returned}
  const final=s[state];
  delete s[state];
  assert.equal(assess(s).status,inverse?'RESTORE_REBOOT_REQUESTED':'REBOOT_REQUESTED');
  assert.equal(assess(s)[key],false);
  for(const field of ['ready','licensed','configurationLoaded','provisioned','prompt']){
   s[state]={...final,[field]:field==='prompt'?'REBOOT REQUIRED':false};
   const result=assess(s);
   assert.equal(result[key],false);
   if(field==='prompt')assert.equal(result.status,inverse?'RESTORE_REBOOT_REQUIRED':'REBOOT_REQUIRED');
  }
 }
});

test('reboot evidence cannot bridge copies, hide a stale boot or bypass request chronology',()=>{
 for(const [step,next] of [['provision','after'],['restore','returned']]){
  for(const mutate of [
   (s,r)=>delete r.required,(s,r)=>delete r.request,(s,r)=>r.required.prompt='Active',
   (s,r)=>r.required.at=s[step].at,(s,r)=>r.request.at=r.required.at,(s,r)=>s[next].at=r.request.at,
   (s,r)=>r.required.modules='ltm',(s,r)=>r.request.result='ASSUMED',(s,r)=>r.request.action='START',
   (s,r)=>r.request.target=s[step].grant.references[1].target,
   (s,r)=>s[next].boot=r.request.boot,s=>s[next].boot=s[step].grant.references[0].boot,
   s=>s[next].boot=s.before.boot,s=>delete s[step].reboot,
   ...['point','config','boot'].flatMap(k=>[(s,r)=>r.required[k]=hash('bad'),(s,r)=>r.request[k]=hash('bad')]),
   ...['point','config'].map(k=>s=>s[next][k]=hash('bad'))
  ]){
   const s=sample(1,true,true);
   mutate(s,s[step].reboot);
   rejects(s);
  }
 }
});
