// Synthetic buffers only, never published as observations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifyProjectedReceipt} from './waf107-projected-receipt.mjs';

import {wafGraphScope,wafGraphFixture} from './waf107-bind.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source='e5189c958f156a48334e297f621ffb728bfa0e9f';
const code='5143c794368b41966f92934b1314eedfba4e27963fc55b6e161045787e802e15';
const first=family=>JSON.parse(readFileSync(new URL('../evidence/waf-107-'+family+'-1.json',import.meta.url)));
function sample(side,started=1800000000000){
 const step='waf-split',key=step+side;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[+side-1],modules:'asm,ltm',saved:side==='1'?references[0].saved:hash('copy saved'),disposableCopy:true,config:hash('copy config'),
  boot:hash('copy boot'),point:hash('copy point'),running:hash('copy running')};
 const scope=wafGraphScope;
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:scope(side,step,moduleTrial)};
 const original=first('split').result;
 const {version,build,modules}=original;
 const result={result:'OBSERVED',status:'RESTORED',scope:wafGraphFixture(),version,build,modules,
  fixedGraphRollbackVerified:true,selectedFieldsVerified:true,
  ...Object.fromEntries(Object.entries(original).slice(6))};
 const actions=
  ['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED no'];
 const guards=actions.map((_,i)=>started+(i+1)*5000),finished=guards.at(-1)+5000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:actions[i],fixture:result.scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,files,proof,side,scope,step,key,result,started,guards,finished};
}
const args=s=>[bytes(s.grant),s.side,s.files,s.proof];
const error={message:'WAF_PROJECTION_UNCONFIRMED'};
const rejects=s=>assert.throws(()=>verifyProjectedReceipt(...args(s)),error);
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,frame=JSON.parse(s.files[key]);
 mutate(frame);
 s.files[key]=bytes(frame);
}
for(const side of ['1','2']){
 test('slot '+side+' reduces only six complete guards, a closed trial and matching copy inventories',()=>{
  const s=sample(side);
  assert.deepEqual(verifyProjectedReceipt(...args(s)),{version:'1.07',source,slot:+side,grant:hash(bytes(s.grant)),trial:code,
   started:s.started,guards:s.guards,finished:s.finished,grantClosed:true,managementRestored:true,baselineMatched:true,result:s.result});
  for(const mutate of [
   s=>s.side=side==='1'?'2':'1',s=>s.grant.code=hash('other'),s=>s.proof.source=hash('other').slice(0,40),
   s=>s.grant.wizardFixture=hash('other'),s=>s.grant.deploymentEnabled=true,
   s=>s.grant.expires=s.started+100000,s=>s.proof.before=s.proof.after,s=>s.proof.after.running=hash('drift'),
   s=>s.grant.moduleTrial.disposableCopy=false,s=>s.grant.binding.pair.reverse().pop(),
   s=>s.files.extra=bytes({}),s=>edit(s,'result',f=>f.value=first('split').result)
  ]){
   const r=sample(side);
   mutate(r);r.proof.closure=bytes(r.grant);
   rejects(r);
  }
  for(const k of Object.keys(s.result)){
   const r=sample(side);edit(r,'result',f=>delete f.value[k]);rejects(r);
  }
  for(let i=1;i<=6;i++){
   const r=sample(side);edit(r,'guard-'+i,f=>f.value.action='other');rejects(r);
  }
 });
}
