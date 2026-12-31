// Synthetic buffers only, never published as observations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifySignatureReceipt} from './waf107-signature-receipt.mjs';

import {wafSignatureScope,wafSignatureFixture} from './waf107-signature-live.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source='dee85f410178deedb682a712d2ec701c31177bec';
const code='ceeb7c34295c993285f9da8180f983522aa16a2f68b3a1903c4ccaa12a2ff9c9';
function sample(side,started=1800000000000){
 const step='waf-signature',key=step+side;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[+side-1],modules:'asm,ltm',saved:side==='1'?references[0].saved:hash('copy saved'),disposableCopy:true,config:hash('copy config'),
  boot:hash('copy boot'),point:hash('copy point'),running:hash('copy running')};
 const scope=wafSignatureScope;
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:scope(side,step,moduleTrial)};
 const policy={name:'qa_guard',template:{name:'POLICY_TEMPLATE_RAPID_DEPLOYMENT'},
  enforcementMode:'blocking','signature-settings':{signatureStaging:true},signatures:[{signatureId:200104718,enabled:true,performStaging:false}]};
 const result={result:'OBSERVED',status:'RESTORED',scope:wafSignatureFixture(),version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
  family:'waf-signature',method:'tmsh-json-load',proposal:hash(bytes({policy})),inverse:hash('delete asm policy /Common/qa_guard'),
  signatureId:200104718,revision:side==='1'?'28':'98',installedVendor:true,selectedFieldsVerified:true,staging:false,
  blockingMode:'enabled',enforcementMode:'blocking',alarmAndBlockVerified:false,effectiveFlagsMatched:true,postStateInverse:'CLEAN',
  inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,offlineRollbackVerified:false,policyContentVerified:false,
  serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 const actions=
  ['BEGIN','IMPORT','REMOVE','RESTORED no'];
 const guards=actions.map((_,i)=>started+(i+1)*5000+(i>=2?20000:0)),finished=guards.at(-1)+5000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:actions[i],fixture:result.scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,files,proof,side,scope,step,key,result,started,guards,finished};
}
const args=s=>[bytes(s.grant),s.side,s.files,s.proof];
const error={message:'WAF_SIGNATURE_RECEIPT_UNCONFIRMED'};
const rejects=s=>assert.throws(()=>verifySignatureReceipt(...args(s)),error);
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,frame=JSON.parse(s.files[key]);
 mutate(frame);
 s.files[key]=bytes(frame);
}
for(const side of ['1','2']){
 test('slot '+side+' reduces only four complete guards, a closed trial and matching copy inventories',()=>{
  const s=sample(side);
  assert.deepEqual(verifySignatureReceipt(...args(s)),{version:'1.07',source,slot:+side,grant:hash(bytes(s.grant)),trial:code,
   started:s.started,guards:s.guards,finished:s.finished,grantClosed:true,managementRestored:true,baselineMatched:true,result:s.result});
  for(const mutate of [
   s=>s.side=side==='1'?'2':'1',s=>s.grant.code=hash('other'),s=>s.proof.source=hash('other').slice(0,40),
   s=>s.grant.wizardFixture=hash('other'),s=>s.grant.deploymentEnabled=true,
   s=>s.grant.expires=s.started+100000,s=>s.proof.before=s.proof.after,s=>s.proof.after.running=hash('drift'),
   s=>s.grant.moduleTrial.disposableCopy=false,s=>s.grant.binding.pair.reverse().pop(),
   s=>s.files.extra=bytes({}),s=>edit(s,'result',f=>f.value.extra='forged'),
   s=>edit(s,'result',f=>f.at=s.guards.at(-1)+2999),s=>edit(s,'guard-3',f=>f.at=s.guards[1]+18000),
   s=>edit(s,'intent',f=>f.value.side='9'),s=>edit(s,'guard-2',f=>f.value.fixture=hash('other')),
   s=>s.files[s.key+'-result']=Buffer.concat([s.files[s.key+'-result'],Buffer.from(' ')]),
   ...[0,1,'',true,'-1','0','1e3','02','22\n','1234567890123456'].map(v=>s=>edit(s,'result',f=>f.value.revision=v)),
   ...Object.entries({signatureId:200001475,staging:true,installedVendor:false,policyContentVerified:true,
    postStateInverse:'REVIEW',effectiveFlagsMatched:false,reconciled:true,alarmAndBlockVerified:true,deploymentEnabled:true})
    .map(([k,v])=>s=>edit(s,'result',f=>f.value[k]=v))
  ]){
   const r=sample(side);
   mutate(r);r.proof.closure=bytes(r.grant);
   rejects(r);
  }
  for(const k of Object.keys(s.result)){
   const r=sample(side);edit(r,'result',f=>delete f.value[k]);rejects(r);
  }
  for(let i=1;i<=4;i++){
   const r=sample(side);edit(r,'guard-'+i,f=>f.value.action='other');rejects(r);
  }
 });
}
