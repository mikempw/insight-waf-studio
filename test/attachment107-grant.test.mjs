// Synthetic enrollment and copy identities. No guests or device connections.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {attachmentScope,attachmentTarget} from './attachment107-grant.mjs';
import {fileScope107,fileTarget107,combinedTarget} from './module106-grant.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const step='attachment-lifecycle',fixture=sha('fixed HTTP listener attachment');
function sample(side){
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:sha('target'+i),boot:sha('boot'+i),point:sha('point'+i),
  config:sha('config'+i),running:sha('running'+i),saved:sha('saved'+i)
 }));
 const ref={...references[Number(side)-1],disposableCopy:true,boot:sha('copy boot'),config:sha('copy config'),
  point:sha('copy point'),running:sha('copy running')};
 const binding={inventory:sha('inventory'),journalDigest:sha('journal'),
  pair:references.map((r,i)=>[r.target,sha('scope'+i)]).reverse()};
 return {scope:'workflow94',schema:1,issued:100,expires:1200100,disposableCopies:false,
  deploymentEnabled:false,service:'qa_origin/priority/5-15-5',code:sha('revision'),binding,references,
  moduleTrial:ref,wizardFixture:attachmentScope(side,step,ref,fixture)};
}

for(const side of ['1','2']){
 test('attachment on slot '+side+' binds a single copy, its current state and the fixed listener trial',()=>{
  const grant=sample(side),ref=grant.moduleTrial;
  const check=g=>attachmentTarget(g,side,step,fixture);
  assert.equal(validateTrialGrant('workflow94',grant,grant.binding,101),grant);
  assert.equal(check(grant),ref);
  assert.equal(grant.wizardFixture,sha(JSON.stringify(['107/attachment-copy',side,step,ref,fixture])));
  for(const patch of [{scope:'ha94'},{deploymentEnabled:true},{disposableCopies:true},
   {moduleWorker:{}},{platformTrial:{}},{cleanup:undefined},{moduleTrial:grant.references[Number(side)-1]},
   {wizardFixture:fileScope107(side,'rule-lifecycle',ref,fixture)}])
   assert.throws(()=>check({...grant,...patch}),/ATTACHMENT_SCOPE/);
  for(const alternate of ['rule-lifecycle','template-lifecycle','combined-provision','attachment-lifecycle ','survey'])
   assert.throws(()=>attachmentTarget(grant,side,alternate,fixture),/ATTACHMENT_SCOPE/);
  for(const candidate of [1,2,'0','01',side==='1'?'2':'1'])
   assert.throws(()=>attachmentTarget(grant,candidate,step,fixture),/ATTACHMENT_SCOPE/);
  for(const value of [undefined,sha('different'),fixture+' ',fixture.toUpperCase(),[fixture]])
   assert.throws(()=>attachmentTarget(grant,side,step,value),/ATTACHMENT_SCOPE/);
  for(const other of [fileTarget107,combinedTarget])assert.throws(()=>other(grant,side,step,fixture));
  for(const field of ['boot','config','point','running','saved','target']){
   const moduleTrial={...ref,[field]:sha('changed')};
   assert.throws(()=>check({...grant,moduleTrial}),/ATTACHMENT_SCOPE/);
  }
 });

 test('slot '+side+' rejects a rebound original, mismatched saved files or altered enrollment',()=>{
  const grant=sample(side),ref=grant.moduleTrial;
  const check=g=>attachmentTarget(g,side,step,fixture);
  const rebind=patch=>{
   const moduleTrial={...ref,...patch};
   return check({...grant,moduleTrial,wizardFixture:attachmentScope(side,step,moduleTrial,fixture)});
  };
  for(const patch of [{target:grant.references[2-Number(side)].target},{name:'other'},{modules:'apm,asm,ltm'},
   {saved:sha('saved change')},{disposableCopy:false},{running:null},{extra:true}])
   assert.throws(()=>rebind(patch),/ATTACHMENT_SCOPE/);
  for(const original of grant.references)for(const field of ['boot','config','point'])
   assert.throws(()=>rebind({[field]:original[field]}),/ATTACHMENT_SCOPE/);
  for(const mutate of [
   refs=>refs.reverse(),refs=>refs.pop(),refs=>refs.push(refs[0]),refs=>refs[0].disposableCopy=true,
   refs=>refs[1].modules='ltm',refs=>refs[Number(side)-1].saved=sha('other'),
   ...['target','boot','config','point'].map(field=>refs=>refs[1][field]=refs[0][field])
  ]){
   const references=structuredClone(grant.references);
   mutate(references);
   assert.throws(()=>check({...grant,references}),/ATTACHMENT_SCOPE/);
  }
 });
}
