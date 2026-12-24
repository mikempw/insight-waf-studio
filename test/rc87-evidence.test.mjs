import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {selectCases,parseCorpus} from './ve-corpus.mjs';
import {project87} from '../scripts/rc87-evidence.mjs';
import {attach87} from './rc87-reviews.mjs';
import live from './rc87-live.json' with {type:'json'};
import {review87} from '../public/readiness.mjs';
import prior from './rc86-live.json' with {type:'json'};
import drift from './rc73-live.json' with {type:'json'};
import inputs from './rc87-inputs.json' with {type:'json'};
import {cases86} from './rc86-cases.mjs';
import snapshot from '../public/qualification-data.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
function synthetic(key,at){
 const transcript=selectCases(key).map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n');
 const report={...parseCorpus(transcript,key),rollbackVerified:false,deploymentEnabled:false};
 return structuredClone({before:drift,after:drift,report,recordedAt:new Date(at).toISOString()});
}
const start=Date.parse(prior.recordedAt);
const reports=[synthetic('rc87-asm',start+1000),synthetic('rc87-apm',start+2000)];

test('all fixed inputs for both profiles are inert, digest-pinned lab declarations',()=>{
 assert.equal(inputs.length,21);
 assert.equal(inputs.flatMap(r=>r.sources).length,27);
 for(const key of ['rc87-asm','rc87-apm']){
  const selected=selectCases(key);
  assert.equal(selected.length,key==='rc87-asm'?21:6);
  assert.equal(new Set(selected.map(c=>c.sha256)).size,selected.length);
  for(const {text,sha256} of selected){
   assert.equal(hash(text),sha256);
   assert.doesNotMatch(text,/['\r\0]|BEGIN PRIVATE KEY/);
   if(/password/.test(text))assert.match(text,/admin-encrypted-password @EPHEMERAL@ /);
  }
  const rows=reports[key==='rc87-asm'?0:1].report.rows;
  assert.equal(rows.filter(r=>r.templateSha256&&!r.sha256).length,1);
 }
});
test('evidence rejects substitutions, missing records, inconsistent clocks and authorizing flags',()=>{
 for(const alter of [
  r=>r.reverse(),r=>r.pop(),r=>r[1].report.rows.pop(),r=>r[0].report.rows.reverse(),
  r=>r[1].report.rows[0].status='INCONCLUSIVE',r=>r[0].report.provisioned.reverse(),
  r=>r[1].report.rollbackVerified=true,r=>r[1].report.deploymentEnabled=true,
  r=>r[0].after.quarantines=0,r=>r[1].before.profiles[0].historicalBaselineMatched=true,
  r=>r[0].recordedAt=prior.recordedAt,r=>r[1].recordedAt=r[0].recordedAt,
  r=>r[1].report.rows.find(x=>x.templateSha256).sha256=hash('credential')
 ]){
  const copy=structuredClone(reports);
  alter(copy);
  assert.throws(()=>project87(prior,copy,start+3000));
 }
 assert.throws(()=>project87(prior,reports,start+1999));
 assert.throws(()=>project87(prior,reports,start+3600001));
});
test('each hold has a recorded input, with distinct release and provisioning constraints',()=>{
 const cases=new Map(),source=new Map();
 const fixtures=[...inputs,...cases86()];
 for(const row of snapshot.rows.filter(r=>r.reviewAction)){
  const ref=row.sources[0][1];
  const input=inputs.find(r=>r.sources.some(s=>s.modules===row.modules&&s.source+' #'+s.index===ref));
  if(!input)continue;
  const id=[row.version,row.build,row.modules,input.sha256].join('/');
  assert.equal(row.validation87.original,ref);
  cases.set(id,structuredClone(row));
  source.set(id,input.text);
 }
 assert.equal(cases.size,27);
 assert.equal(fixtures.length,90);
 const summary=snapshot.rows.filter(r=>r.reviewAction);
 const totals=summary.filter(r=>r.validation87);
 assert.equal(totals.length,74);
 assert.equal(totals.filter(r=>r.validation87.template).length,3);
 assert.equal(totals.filter(r=>r.validation87.hardware).length,1);
 assert.equal(totals.filter(r=>r.validation87.matching).length,53);
 assert.ok(totals.every(r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW'&&r.rollback===0));
 assert.equal(snapshot.rows.filter(r=>r.validation87).length,74);
 const example=project87(prior,reports,start+2000);
 assert.throws(()=>attach87(cases,source,example),/27 !== 74/);
 const row=cases.values().next().value;
 row.build='0.0.26';
 assert.throws(()=>attach87(cases,source,example),/0.0.26/);
});

test('RC87 operator snapshot and new receipts match the complete ordered suite',()=>{
 const {recordedAt,declarations,batches,negativeControls}=live;
 assert.deepEqual(review87,{recordedAt,declarations,batches,negativeControls});
 const first={...prior,recordedAt:live.firstRun.recordedAt,transactionReceiptAt:live.firstRun.transactionReceiptAt};
 const checked=['rc87-asm','rc87-apm'].map((key,i)=>synthetic(key,Date.parse(live.checks[i].observedAt)));
 assert.deepEqual(project87(first,checked,Date.parse(recordedAt)),live);
 assert.equal(declarations+batches+negativeControls,149);
});
