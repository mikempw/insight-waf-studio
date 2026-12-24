// Run with Node 24. Replay the 73 VE holds only. The receipt index records
// historical appliance responses. A lookup is never a new MCPD prediction.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {runInNewContext} from 'node:vm';
import index,{lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import snapshot from '../public/qualification-data.mjs';
import {refresh,replayBase} from '../test/rc30-coverage.mjs';
import {reviewBindings} from '../test/rc88-review-bindings.mjs';
import {teardown} from '../test/qualification-recovery.mjs';
import {expectedReviews} from '../test/rc88-review-trial.mjs';
import {projectReviews88} from './rc88-evidence.mjs';
import first from '../test/rc88-ve-live.json' with {type:'json'};
import paired from '../test/rc88-ve-forecast.json' with {type:'json'};
import repeat from '../test/rc88-ve-repeat.json' with {type:'json'};

const hash=x=>createHash('sha256').update(x).digest('hex');
function replayWorker(engine){
 const bytes=readFileSync(new URL('../test/recorded-rc88/offline-worker.js',import.meta.url));
 assert.equal(hash(bytes),engine);
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(bytes.toString(),worker);
 return async (query,base,change,undo)=>{
  worker.result=null;
  await worker.onmessage({data:{strict:true,base,change,mode:undo?9:1,network:'',
   target:query.version+(undo?'\n'+undo:'')}});
  const r=worker.result;
  assert.deepEqual([r.target_version,r.strict,r.mode,r.status,r.native_verified],
   [query.version,true,'merge','REVIEW',false]);
  const digest=r.change_report.sha256;
  assert.deepEqual([digest.baseline,digest.proposal],[query.baselineSha256,query.proposalSha256]);
  assert.equal(r.rollback_gate.verified,false);
  assert.equal(r.rollback_gate.status,'BLOCKED');
  assert.equal(r.change_report.decision,'BLOCK');
  assert.equal(r.generated_rollback.script,undefined);
  if(undo){
   assert.equal(digest.rollback,hash(undo));
   assert.equal(r.manual_rollback.status,'REVIEW');
   assert.equal(r.manual_rollback.matches_baseline,true);
  }
  return r;
 };
}

export async function reviewReplay(lookup=lookupMcpd){
 const bindings=await reviewBindings();
 const {version,build,worker}=bindings;
 assert.equal(index.engine,worker);
 assert.equal(snapshot.engine,worker);
 const reports=expectedReviews();
 for(const receipt of [first,repeat,paired]){
  const {recordedAt,batches,suites,...record}=receipt;
  assert.deepEqual(projectReviews88({...record,reports},Date.parse(recordedAt)),receipt);
  assert.deepEqual([receipt.version,receipt.build],[version,build]);
 }
 assert.ok(first.finished<repeat.started&&repeat.finished<paired.started);
 assert.equal(new Set([first.evidence,repeat.evidence,paired.evidence]).size,3);
 const verify=replayWorker(worker),db=new DatabaseSync(':memory:');
 const cases=[],templates=[],seen=new Set();
 try{
  const inputs=new Map();
  const replay=await refresh(db,null,(id,text)=>inputs.set(id,text));
  assert.equal(replay.engine,worker);
  const sources=db.prepare('SELECT batch,ordinal,status FROM observations WHERE case_id=? ORDER BY batch,ordinal');
  for(const row of bindings.rows){
   const {original:proposalSha256,profile:modules}=row;
   const id=[version,build,modules,proposalSha256].join('/');
   assert.ok(!seen.has(id));
   seen.add(id);
   const base=replayBase(id),change=inputs.get(id);
   assert.equal(hash(change),proposalSha256);
   const query={version,build,modules,proposalSha256,baselineSha256:hash(base)};
   const hit=lookup(query);
   assert.ok(hit,'Review is missing exact historical metadata');
   for(const [k,v] of Object.entries(query))assert.equal(hit[k],v);
   const template=change.includes('@EPHEMERAL@');
   assert.deepEqual([hit.engine,hit.native,hit.strict,hit.rollback,hit.template,hit.decision,hit.exact,hit.eligible],
    [worker,'ACCEPTED','REVIEW',false,template,template?'TEMPLATE':'ACCEPTED',!template,false]);
   const item=snapshot.rows[hit.rowIndex];
   assert.deepEqual([item.version,item.build,item.modules,item.status,item.verdict,item.rollback],
    [version,build,modules,'ACCEPTED','REVIEW',0]);
   const historical=sources.all(id);
   assert.ok(historical.length>0&&historical.every(h=>h.status==='ACCEPTED'));
   const references=historical.map(h=>h.batch+' #'+h.ordinal);
   assert.deepEqual(references,item.sources.map(s=>s[1]));
   const profiles=reports.filter(report=>report.rows.some(r=>r[template?'templateSha256':'sha256']===proposalSha256&&
    r.status==='ACCEPTED'&&r.exit===0)).map(report=>report.provisioned.join(','));
   const sameProfile=profiles.includes(modules);
   assert.ok(profiles.length>0);
   assert.equal(sameProfile,row.matchingOriginalMerge);
   assert.equal(item.validation88.recordedAt,first.recordedAt);
   assert.equal(item.validation88.template,template);
   assert.deepEqual(item.validation88.profiles,profiles);
   assert.equal(item.validation88.matching,sameProfile);
   const model=await verify(query,base,change);
   assert.deepEqual([...new Set(model.findings.map(f=>f.code))],hit.warnings);
   assert.deepEqual(hit.warnings,item.findings);
   const undo=teardown(change);
   assert.equal(!!undo,item.structural);
   if(undo)await verify(query,base,change,undo);
   if(template){
    assert.ok(change.startsWith('apm aaa ldap '));
    templates.push({case:row.case,modules,source:item.validation87.original,sameProfile});
   }
   cases.push({case:row.case,...query,references,template,historical:hit.native,
    repeatProfiles:profiles,sameProfile,strict:model.status,findings:hit.warnings,
    structuralInverseSha256:undo?hash(undo):null,rollbackVerified:false,status:'HOLD'});
  }
 }finally{db.close()}
 assert.equal(seen.size,73);
 return {scope:'VE',version,build,worker,recordedAt:[first.recordedAt,repeat.recordedAt,paired.recordedAt],
  freshDeviceEvidence:false,rollbackVerified:false,deploymentEnabled:false,status:'HOLD',
  totals:{historicalAccepted:cases.length,literal:cases.length-templates.length,templates:templates.length,
   sameProfileRepeat:cases.filter(c=>c.sameProfile).length,
   sameProfileLiteralRepeat:cases.filter(c=>c.sameProfile&&!c.template).length,
   strictReview:cases.filter(c=>c.strict==='REVIEW').length,
   structuralOnly:cases.filter(c=>c.structuralInverseSha256).length},
  limitations:[
   'The historical outcome came from a recorded lab validation. The local replay uses a synthetic baseline and cannot predict MCPD acceptance of edited inputs.',
   'LDAP hashes identify templates. The lab substituted temporary values. No customer credentials or binds were tested.',
   'A repeat on another profile cannot verify the original provisioning. Structural inverse matches do not establish safe recovery or service behavior.'
  ],templates,cases};
}
if(import.meta.main)console.log(JSON.stringify(await reviewReplay(),null,2));
