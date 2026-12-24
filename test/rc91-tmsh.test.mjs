import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {tmshIndex} from '../scripts/rc91-tmsh-index.mjs';
import {pairedLtm,ltmForecast,labBase,serviceDraft,ltmExample} from '../public/rc91-tmsh.mjs';
import {editorRows,routeRows,recordedBatch} from '../public/recorded-batches.mjs';
import {vectors} from './rc91-ltm-trial.mjs';
import repeat from './rc91-ve-ltm-repeat.json' with {type:'json'};
import live from './rc91-ve-ltm.json' with {type:'json'};

function worker(){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 return async change=>{
  await ctx.onmessage({data:{mode:7,strict:true,target:'',network:'',base:labBase,change}});
  return structuredClone(ctx.result);
 };
}

test('browser lab records require complete ordered agreement across both profiles',()=>{
 const {started,finished,evidence}=repeat;
 assert.ok(started>live.finished&&evidence!==live.evidence);
 assert.deepEqual(repeat,{...live,started,finished,evidence});
 assert.equal(tmshIndex(repeat),tmshIndex(live));
 assert.equal(tmshIndex(),readFileSync('public/rc91-tmsh-data.mjs','utf8').replaceAll('\r\n','\n'));
 for(const mutate of [x=>x.profiles.reverse(),x=>x.rejected[1].pop(),x=>x.rejected.forEach(ids=>ids.pop()),
  x=>x.unchanged=false,x=>x.validationOnly=false,x=>x.build='other',x=>x.perProfile--]){
  const r=structuredClone(live);mutate(r);assert.throws(()=>tmshIndex(r));
 }
});

test('independent forecast, Rust, WASM and exact lab records agree on the paired LTM suite',async()=>{
 const run=worker();
 const counts={ACCEPTED:0,REJECTED:0,held:0,alternatives:0};
 for(const {id,commands} of vectors()){
  const change=commands.join('\n'),t=await run(change);
  if(process.platform==='linux'&&process.arch==='x64'){
   const result=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:5000,
    input:JSON.stringify({operation:'verify',mode:'transaction',strict:true,base:labBase,change})});
   assert.equal(result.status,{PASS:0,FAIL:1,REVIEW:2}[t.status]);
   assert.deepEqual(JSON.parse(result.stdout),t);
  }
  const forecast=await ltmForecast(t,labBase,change);
  const record=pairedLtm(change);
  assert.equal(record.id,id);
  assert.equal(pairedLtm(commands.join('\r\n')+'\r\n'),record);
  assert.equal(pairedLtm(change+' '),null);
  assert.equal(pairedLtm(change+'\n# more'),null);
  assert.equal(pairedLtm(change.replaceAll('qa_','custom_')),null);
  for(const rejected of repeat.rejected){
   const bad=rejected.includes(id);
   assert.equal(record.outcome,bad?'REJECTED':'ACCEPTED',id);
   assert.equal(forecast,bad?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE',id);
   assert.equal(record.code,bad?'01020036':null);
  }
  if(record.alternative){
   counts.alternatives++;
   assert.equal(pairedLtm(record.alternative).outcome,'ACCEPTED');
   assert.equal((await run(record.alternative)).rollback_gate.verified,true);
  }
  counts[record.outcome]++;
  if(t.status==='REVIEW'){
   counts.held++;
   assert.equal(t.rollback_gate.verified,false);
  }
  assert.equal(t.native_verified,false);
 }
 assert.deepEqual(counts,{ACCEPTED:70,REJECTED:9,held:58,alternatives:29});
});

test('edits are re-evaluated, and coverage gaps and substituted reports yield unknown',async()=>{
 const run=worker(),draft=ltmExample.replaceAll('qa_','custom_');
 assert.ok(serviceDraft(draft));
 assert.equal(pairedLtm(draft),null);
 const t=await run(draft);
 assert.equal(await ltmForecast(t,labBase,draft),'ACCEPTANCE_POSSIBLE');
 for(const value of [draft+'\nsubmit cli transaction',draft+'; quit',draft+'\n# extra',draft+'\n\n',null]){
  assert.equal(serviceDraft(value),false);
  assert.equal(await ltmForecast(t,labBase,value),'UNKNOWN');
 }
 assert.equal(await ltmForecast(t,labBase,ltmExample),'UNKNOWN');
 assert.equal(await ltmForecast(t,labBase+'\n',draft),'UNKNOWN');
 for(const mutate of [x=>x.target_version='unverified',x=>x.staged_count--,x=>x.coverage.truncated=true,
  x=>x.coverage.indexed_only++,x=>x.findings[0].code='UNKNOWN',x=>x.coverage.gaps[0].codes.push('OPAQUE'),
  x=>x.cancelled=true,x=>x.strict=false,x=>x.change_report.sha256.proposal='']){
  const edited=structuredClone(t);mutate(edited);
  assert.equal(await ltmForecast(edited,labBase,draft),'UNKNOWN');
 }
 const missing=draft.replace('pool /Common/custom_pool profiles','pool /Common/missing profiles');
 assert.notEqual(draft,missing);
 assert.equal(await ltmForecast(await run(missing),labBase,missing),'UNKNOWN');
});

test('independent replay of 16 accepted editor and TLS batches outside the new trial',async()=>{
 const run=worker();
 const examples=[...editorRows,...routeRows].filter(({commands})=>commands.every(c=>
  /^(create|delete|modify) ltm (?:node|monitor https|virtual|pool) /.test(c)));
 const batch=new Set(examples.map(r=>r.commands.join('\n')));
 assert.equal(batch.size,16);
 for(const text of batch){
  assert.equal(pairedLtm(text),null);
  assert.ok(['change','cleanup'].includes(recordedBatch(text)?.kind));
  assert.equal(await ltmForecast(await run(text),labBase,text),'ACCEPTANCE_POSSIBLE');
 }
});
