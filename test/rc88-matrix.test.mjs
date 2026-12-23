import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {refresh} from './rc30-coverage.mjs';
import snapshot from '../public/qualification-data.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import {projectReviews88} from '../scripts/rc88-evidence.mjs';
import {attachReviews88} from './rc88-matrix.mjs';

function syntheticReceipt(){
 return projectReviews88({result:'OBSERVED',status:'HOLD',purpose:'ve-merge',version:'17.5.1.6',build:'0.0.25',
  started:100,finished:200,evidence:'a'.repeat(64),reports:expectedReviews(),
  profiles:['asm,ltm','apm,ltm'].map(modules=>({modules,reason:'RAW_MATCH'})),
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false},205);
}
test('map 95 checks to exact original declarations, templates and provisioning without promoting any hold',async()=>{
 const db=new DatabaseSync(':memory:'),inputs=new Map(),cases=new Map();
 try{
  await refresh(db,undefined,(id,text)=>inputs.set(id,text));
  const ids=new Map(db.prepare('SELECT batch, ordinal, case_id FROM observations').all().map(o=>[o.batch+' #'+o.ordinal,o.case_id]));
  for(const row of snapshot.rows){
   const copy=structuredClone(row);
   delete copy.validation88;
   cases.set(ids.get(row.sources[0][1]),copy);
  }
 }finally{db.close()}
 const receipt=syntheticReceipt();
 for(const edit of [r=>r.suites.reverse(),r=>r.suites[0].count--,r=>r.reentryAuthorized=true,r=>r.batches++]){
  const bad=structuredClone(receipt);edit(bad);
  await assert.rejects(attachReviews88(cases,inputs,bad));
 }
 const changed=new Map(inputs);
 const id=[...cases].find(([,r])=>r.reviewAction==='alternative')[0];
 changed.set(id,inputs.get(id)+' ');
 await assert.rejects(attachReviews88(cases,changed,receipt));
 assert.ok([...cases.values()].every(r=>!r.validation88));
 await attachReviews88(cases,inputs,receipt);
 const covered=[...cases.values()].filter(r=>r.validation88);
 assert.equal(covered.length,73);
 assert.ok(covered.every(r=>r.verdict==='REVIEW'&&r.rollback===0&&!r.validation87.hardware));
 assert.equal(covered.filter(r=>r.validation88.alternative?.recordedRemoval===false).length,29);
});
