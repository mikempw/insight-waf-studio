// Cross-reference fresh verify-merge receipts by exact declaration and
// original module profile. Repeated texts may cover multiple contexts.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {assessBehavior} from './rc88-behavior.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import {projectReviews88} from '../scripts/rc88-evidence.mjs';

export async function attachReviews88(cases,inputs,receipt){
 const reports=expectedReviews();
 const {recordedAt,batches,suites,...record}=receipt;
 assert.deepEqual(projectReviews88({...record,reports},Date.parse(recordedAt)),receipt);
 const seen=new Map(),used=new Set();
 for(const report of reports){
  const profile=report.provisioned.join(',');
  for(const row of report.rows){
   const key=row.sha256??row.templateSha256;
   const entry=seen.get(key)??{profiles:[],template:!!row.templateSha256};
   assert.equal(entry.template,!!row.templateSha256);
   assert.ok(!entry.profiles.includes(profile));
   entry.profiles.push(profile);
   seen.set(key,entry);
  }
 }
 const behavior=await assessBehavior();
 const updates=[],links=new Map(behavior.pairs.map(p=>[behavior.cases[p.original].sha256,p]));
 const totals={review:0,matched:0,templates:0,alternatives:0};
 for(const [id,item] of cases){
  if(item.status!=='ACCEPTED'||item.verdict!=='REVIEW'||item.reviewAction==='hardware')continue;
  const text=inputs.get(id);
  const digest=createHash('sha256').update(text).digest('hex');
  assert.equal(id,[receipt.version,receipt.build,item.modules,digest].join('/'));
  const proof=seen.get(digest);
  assert.ok(proof);
  assert.equal(proof.template,text.includes('@EPHEMERAL@'));
  assert.deepEqual(proof.profiles,item.validation87.profiles);
  used.add(digest);
  const observation={...proof,recordedAt,matching:proof.profiles.includes(item.modules)};
  totals.review++;
  if(observation.matching)totals.matched++;
  if(proof.template)totals.templates++;
  if(item.reviewAction==='alternative'){
   const pair=links.get(digest);
   assert.ok(pair);
   const control=behavior.cases[pair.alternative];
   const target=cases.get([receipt.version,receipt.build,item.modules,control.sha256].join('/'));
   assert.ok(target?.sources.some(s=>s[1]===item.correction.reference));
   assert.equal(target.verdict,'PASS');
   assert.equal(target.rollback,1);
   assert.equal(control.modules,item.modules);
   assert.deepEqual(seen.get(control.sha256),{profiles:['asm,ltm'],template:false});
   used.add(control.sha256);
   observation.alternative={recordedRemoval:!!control.recordedRemoval,flow:control.offline.outcome,
    counters:control.offline.admission==='LIVE_COUNTERS_REQUIRED',test:pair.requiredTest};
   totals.alternatives++;
  }
  updates.push([item,observation]);
 }
 assert.deepEqual(totals,{review:73,matched:52,templates:3,alternatives:47});
 assert.equal(used.size,seen.size);
 for(const [item,observation] of updates)item.validation88=observation;
 return totals;
}
