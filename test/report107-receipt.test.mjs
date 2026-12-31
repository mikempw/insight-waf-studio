// Independently assembled synthetic private inputs. Nothing is published,
// opened on a device or recorded as a trial by these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {secondLevelScope107} from './level107-prerequisite.mjs';
import {secondLevelFixture107} from './level107-second.mjs';
import {asmFixture,asmCommands} from './module106-provision.mjs';
import {asmScope,moduleScope,levelScope107} from './module106-grant.mjs';
import {reportFixture,reportVectors} from './report107-survey.mjs';
import {reportLifecycleFixture,reportGuards} from './report107-lifecycle.mjs';
import {levelFixture107,levelGuards} from './level107-lifecycle.mjs';
import {verifyReportSurveyReceipt,verifyReportLifecycleReceipt,verifyLevelLifecycleReceipt} from './report107-receipt.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const reportSource='561ee49d87f7db2d52a6683057f6b96cb3839727',reportCode='4b5c66984a3e3cb76c113bd39685bb2774d6c1310909d00560244aa2603c8c6b';
const source='7c461442afd6fbdb9508c186ca3019c2ed7d4401';
const code='e8954ff2c9911ba977676c5b86ec80df1a2862eee9e8b8a1ffabca62fe2a6a79';
const S='report-survey',R='report-lifecycle',L='level-lifecycle';
const readers={[S]:verifyReportSurveyReceipt,[R]:verifyReportLifecycleReceipt,[L]:verifyLevelLifecycleReceipt};
const scopes={[S]:reportFixture(),[R]:reportLifecycleFixture(),[L]:levelFixture107()};
const actions={[S]:['begin',...reportVectors().map(([id])=>id),'complete'],[R]:reportGuards,[L]:levelGuards};
const version='17.5.1.6',build='0.0.25';
function syntheticResult(step,modules,scope){
 if(step===S){
  const checks=reportVectors().map(([id],i)=>({id,verdict:['CLEAN','REJECTED 01020036:3','SUBMIT_FAILURE','CLEAN',
   'REJECTED 01020066:3','STAGE_SYNTAX_UNEXPECTED@3','INCONCLUSIVE','CLEAN'][i]}));
  return {version,build,result:'OBSERVED',status:'DISCARDED',scope,modules,disposableCopy:true,checks,
   validationOnly:true,cleanup:true,rollbackVerified:false,deliveryVerified:false,productionApproved:false,deploymentEnabled:false};
 }
 if(step===R){
  const [mail,create,change,restore,remove,unmail]=Object.fromEntries(reportVectors()).cleanup;
  return {result:'OBSERVED',status:'RESTORED',version,build,modules,family:'report',scope,
   proposal:hash(change),inverse:hash(restore),fixtureProposal:hash([mail,create].join('\n')),
   fixtureInverse:hash([remove,unmail].join('\n')),
   controls:{MISSING:'REJECTED 01020036:3',DUPLICATE:'REJECTED 01020066:3'},
   events:['MISSING','READY MAIL','MAIL_VALIDATED','READY CREATE','DUPLICATE','BASELINE',
    'READY CHANGE','READBACK','INVERSE_VALIDATED','READY RESTORE','BASELINE_RESTORED',
    'READY DELETE','MAIL_RESTORED','READY UNMAIL','RESTORED'],
   postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,trafficVerified:false,
   deliveryVerified:false,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
 }
 const command=level=>hash('modify sys provision asm level '+level);
 return {result:'OBSERVED',status:'RESTORED',version,build,modules,row:43,slot:1,scope,
  proposal:command('minimum'),inverse:command('nominal'),module:'asm',before:'nominal',changed:'minimum',restored:'nominal',
  events:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY',
   'INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'],
  validatedAndDiscarded:3,postStateInverse:'CLEAN',promptActive:true,sameBoot:true,runningMatched:true,savedMatched:true,
  cleanup:true,disposableCopy:true,provisioningVerified:true,rollbackVerified:true,restartVerified:false,
  trafficVerified:false,productionApproved:false,deploymentEnabled:false};
}
function sample(step,side='1'){
 const key=step+side,slot=+side,started=1800000000000;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const modules=step===L?'asm,ltm':'afm,asm,avr,gtm,ltm';
 const moduleTrial={...references[slot-1],modules,disposableCopy:true,
  boot:hash('copy boot'),config:hash('copy disk'),point:hash('new point')};
 if(step!==L)Object.assign(moduleTrial,{running:hash('provisioned'),saved:hash('provisioned startup')});
 const prepared=step===L&&side==='2';
 const scope=prepared?secondLevelFixture107():scopes[step];
 const grant={scope:'workflow94',schema:1,issued:started-10,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code:step===L?code:reportCode,binding,references,moduleTrial,
  wizardFixture:prepared?null:(step===L?levelScope107:moduleScope)(side,step,moduleTrial,scope)};
 let asm;
 if(prepared){
  const copy={...moduleTrial,modules:'apm,ltm'};
  const provision='asm-provision',issued=started-180000;
  const prior={...grant,moduleTrial:copy,issued,expires:issued+1800000,
   wizardFixture:asmScope(side,provision,copy,asmFixture(copy,provision))};
  const {forward,inverse}=asmCommands(side,provision);
  asm={closed:bytes(prior),intent:bytes({at:issued+2000,value:{step:provision,side,fixture:prior.wizardFixture}}),
   result:bytes({at:issued+60000,value:{result:'REQUESTED',version,build,prior:'apm,ltm',requested:'asm,ltm',
    forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
    provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}})};
  moduleTrial.running=hash('prepared');
  grant.asmIssued=issued;
  grant.asmRequest=hash(asm.closed);
  grant.wizardFixture=secondLevelScope107(side,step,moduleTrial,scope,grant.asmRequest);
 }
 const guards=actions[step].map((_,i)=>started+(i+1)*(step===L?55000:18000)),finished=guards.at(-1)+3500;
 const proof={source:step===L?source:reportSource,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const result=syntheticResult(step,modules,scope);
 if(prepared){proof.asm=asm;result.slot=2;}
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:actions[step][i],fixture:scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {step,side,key,started,guards,finished,grant,proof,files,result};
}
const args=s=>[bytes(s.grant),s.side,s.files,s.proof];
const error={message:'ROW_RECEIPT_UNCONFIRMED'};
const reject=(s,step=s.step)=>assert.throws(()=>readers[step](...args(s)),error);
function edit(s,suffix,fn){
 const name=s.key+'-'+suffix,frame=JSON.parse(s.files[name]);
 fn(frame);
 s.files[name]=bytes(frame);
}
for(const step of [S,R,L])for(const side of ['1','2']){
 test(step+' slot '+side+' preserves a distinct sanitized result with no deployment or cross-step reuse',()=>{
  const s=sample(step,side);
  const actual=readers[step](...args(s));
  assert.deepEqual(actual,{version:'1.07',source:step===L?source:reportSource,step,row:step===L?43:42,slot:+side,grant:hash(bytes(s.grant)),trial:step===L?code:reportCode,
   started:s.started,guards:s.guards,finished:s.finished,grantClosed:true,managementRestored:true,baselineMatched:true,result:s.result});
  const published=JSON.stringify(actual);
  for(const value of [s.grant.wizardFixture,s.grant.binding.journalDigest,s.grant.binding.inventory,
   ...Object.values(s.grant.moduleTrial).filter(v=>/^[a-f0-9]{64}$/.test(v))])assert.ok(!published.includes(value));
  assert.doesNotMatch(published,/F5BIGIP|\/Common|@example|127\.0\.0|modify sys/);
  for(const other of [S,R,L].filter(id=>id!==step))reject(s,other);
  assert.throws(()=>readers[step](...args(s),step),error);
  for(const k of Object.keys(s.result)){
   const r=sample(step,side);edit(r,'result',f=>delete f.value[k]);reject(r);
  }
  for(const [i] of s.guards.entries()){
   const r=sample(step,side);edit(r,'guard-'+(i+1),f=>f.value.action='wrong');reject(r);
  }
 });
 test(step+' slot '+side+' rejects drift, grant substitution, unclosed actions and malformed records',()=>{
  for(const mutate of [
   s=>s.side=side==='1'?'2':'1',s=>s.grant.code=hash('other'),s=>s.proof.source=hash('other').slice(0,40),
   s=>s.grant.wizardFixture=hash('other'),s=>s.grant.deploymentEnabled=true,s=>s.grant.issued=s.started+1,
   s=>s.grant.expires=s.started+1050000,s=>s.proof.before=s.proof.after,s=>s.proof.after.running=hash('drift'),
   s=>s.proof.after.saved=hash('drift'),s=>s.proof.after.boot=hash('drift'),s=>s.proof.before.point=hash('drift'),
   s=>s.grant.moduleTrial.disposableCopy=false,s=>s.grant.binding.pair.pop(),s=>s.grant.references[0].secret='private',
   s=>s.files.extra=bytes({}),s=>delete s.files[s.key+'-intent'],s=>edit(s,'result',f=>f.value.raw='private'),
   s=>edit(s,'guard-1',f=>f.at=s.started),s=>edit(s,'guard-2',f=>f.value.fixture=s.grant.wizardFixture),
   s=>edit(s,'result',f=>f.at=s.guards.at(-1)+2999),s=>edit(s,'result',f=>f.at=s.grant.expires),
   s=>edit(s,'result',f=>f.value.deploymentEnabled=true),s=>edit(s,'result',f=>f.value.productionApproved=true),
   s=>s.files[s.key+'-result']=Buffer.from('{"private":"no"}\n'),
   s=>s.files[s.key+'-intent']=Buffer.concat([s.files[s.key+'-intent'],Buffer.from(' ')]),
   s=>s.files[s.key+'-guard-1']=Buffer.alloc(16385)
  ]){
   const r=sample(step,side);mutate(r);r.proof.closure=bytes(r.grant);reject(r);
  }
  const r=sample(step,side);
  r.proof.closure=bytes({});reject(r);
  const b=bytes(r.grant);
  assert.throws(()=>readers[step](b,side,r.files,{...r.proof,closure:b}),error);
 });
}
test('survey admits genuine failure vocabulary only at existing case and command ordinals',()=>{
 for(const value of ['STAGE_SYNTAX_INVALID@3','STAGE_OTHER@1','SUBMIT_ERROR','REJECTED 0102abFF:3','INCONCLUSIVE']){
  const s=sample(S);edit(s,'result',f=>f.value.checks[5].verdict=value);
  assert.equal(readers[S](...args(s)).result.checks[5].verdict,value);
 }
 for(const verdict of ['STAGE_OTHER@4','STAGE_ERROR@0','STAGE_ERROR@01','REJECTED 01020036:3 private',
  'CLEAN\n','STAGE_SYNTAX','SUBMIT_UNKNOWN','INCONCLUSIVE extra',null,['CLEAN']]){
  const s=sample(S);edit(s,'result',f=>f.value.checks[5].verdict=verdict);reject(s);
 }
 for(const mutate of [v=>v.checks.reverse(),v=>v.checks.pop(),v=>v.checks[2].id='mail',
  v=>v.rollbackVerified=true,v=>v.status='RESTORED',v=>v.validationOnly=false,v=>v.deliveryVerified=true]){
  const s=sample(S);edit(s,'result',f=>mutate(f.value));reject(s);
 }
});
test('both committed operations require exact controls, fixed commands and enough time to observe restoration',()=>{
 for(const step of [R,L]){
  for(const mutate of [v=>v.events.pop(),v=>v.events.reverse(),v=>v.proposal=v.inverse,v=>v.postStateInverse='INCONCLUSIVE',
   v=>v.cleanup=false,v=>v.trafficVerified=true,v=>v.rollbackVerified=false,...(step===L?
   [v=>v.restartVerified=true,v=>v.promptActive=false,v=>v.savedMatched=false,v=>v.module='apm',v=>v.sameBoot=false]:
   [v=>v.controls.MISSING='CLEAN',v=>v.controls.DUPLICATE='INCONCLUSIVE',v=>v.controls.DUPLICATE='REJECTED 01020066:3 text',
    v=>v.fixtureInverse=v.fixtureProposal,v=>v.gtmSavedRestored=false,v=>v.deliveryVerified=true])]){
   const s=sample(step);edit(s,'result',f=>mutate(f.value));reject(s);
  }
  for(const n of step===L?[3,4]:[2,5,6,8]){
   const s=sample(step);edit(s,'guard-'+n,f=>f.at=s.guards[n-2]+1);reject(s);
  }
 }
});
test('an apparently valid isolated level trial on a modified preimage is ineligible',()=>{
 for(const k of ['running','saved']){
  const s=sample(L),ref=s.grant.moduleTrial;
  ref[k]=hash('tampered');
  s.grant.wizardFixture=levelScope107('1',L,ref,scopes[L]);
  s.proof={source,closure:bytes(s.grant),before:{...ref},after:{...ref}};
  edit(s,'intent',f=>f.value.fixture=s.grant.wizardFixture);
  reject(s);
 }
});
