import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {forecasts,compare,checkActiveForecast} from '../scripts/rc88-native-evidence.mjs';
import {bindPrediction} from '../public/rc88-native.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {checkFilterReceipt,checkSharedReceipt} from './rc91-protocol-trial.mjs';

test('native worker reproduces the frozen raw-input forecasts without archive lookups',async()=>{
 const frozen=JSON.parse(readFileSync('test/rc88-native-forecast.json'));
 const current=await forecasts();
 assert.deepEqual(current,frozen);
 const {tally,differences,unknown}=compare(current);
 assert.deepEqual(differences,[]);
 assert.deepEqual(unknown,[]);
 assert.equal(tally['archive/REVIEW/REJECTION_RISK'],364);
 assert.equal(tally['archive/REVIEW/WARNING_RISK'],12);
 assert.equal(tally['archive/REVIEW/ACCEPTANCE_POSSIBLE'],511);
 assert.equal(Object.values(tally).reduce((a,b)=>a+b,0),3162);
});

test('bind to the exact target and strict report without granting recovery',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.output=v};
 const data={mode:1,strict:true,target:'17.5.1.6',network:'',base:modeledBaseline('asm,ltm'),
   change:'ltm profile dns /Common/warehouse { defaults-from /Common/absent_parent }\n'};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 await ctx.onmessage({data});
 const lab=structuredClone(ctx.output);
 const native={...ctx,output:null,postMessage:v=>native.output=v};
 runInNewContext(readFileSync('public/rc88-native-worker.js','utf8'),native);
 await native.onmessage({data});
 assert.equal(lab.status,'FAIL');
 assert.equal(lab.rollback_gate.verified,false);
 assert.equal(native.output.result.code,'STRICT_FAILURE');
 assert.equal(bindPrediction(lab,structuredClone(native.output)),null);
 // The same unresolved parent in a partial export remains an advisory.
 data.base+='ltm node /Common/existing { address 192.0.2.57 }\n';
 await ctx.onmessage({data});
 await native.onmessage({data});
 const tx=structuredClone(ctx.output);
 assert.equal(tx.status,'REVIEW');
 const candidate=structuredClone(native.output);
 const result=bindPrediction(tx,candidate);
 assert.equal(result.prediction,'REJECTION_RISK');
 assert.ok(result.blocked&&!result.eligible&&!result.rollbackVerified&&!result.nativeVerified);
 for(const patch of [{proposal:'a'.repeat(64)},{baseline:'b'.repeat(64)},{version:'21.1'},{build:'0.0.24'},
   {deploymentEnabled:true},{nativeVerified:true},{eligible:true},{strict:'PASS'},{findings:[]},{result:{prediction:'PASS'}}])
   assert.equal(bindPrediction(tx,{...candidate,...patch}),null);
 for(const patch of [{target:'21.1'},{base:''},{change:''},{change:'x\0y'}]){
  await native.onmessage({data:{...data,...patch}});
  assert.equal(native.output,null);
 }
});

test('RC.91 preserves the RC.88 forward predictions and strictly blocks 182 rejected originals and their measured variants',async()=>{
 const active=await forecasts(false,true);
 assert.equal(active.worker,'a9a3ff3c1f8f13908458ae2a871193efa81e9bb3c09b5f1d853d00369e8442e6');
 const frozen=JSON.parse(readFileSync('test/rc88-native-forecast.json'));
 checkActiveForecast(active,frozen);
 // Every newly accepted APM forecast is exact and profile-bound.
 const currentAPM=active.results.find(g=>g.part===5).rows;
 const priorAPM=frozen.results.find(g=>g.part===5).rows;
 const changed=currentAPM[1].flatMap((v,i)=>v[0]==='PASS'&&priorAPM[1][i][0]!=='PASS'?[i]:[]);
 assert.deepEqual(changed,[123,125,126,149,151]);
 for(const i of changed){
  assert.deepEqual(currentAPM[0][i],priorAPM[0][i]);
  assert.deepEqual(currentAPM[1][i],['PASS','MODELED_PASS','STRICT_PASS']);
 }
 // The separate validation-only readback cannot prove a committed undo.
 // Keep both recorded acceptances distinct from the refused DoS batch.
 const sharedText=readFileSync('test/rc91-ve-shared.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(sharedText).digest('hex'),'a6609bb7973cad16f9eece94c34e10de8c0de8df66d5c0b42613770b646e4bdd');
 const shared=checkSharedReceipt(JSON.parse(sharedText));
 assert.equal(shared.rollbackVerified,false);
 for(const report of readReceipt(5).reports){
  for(const i of [145,149,151])assert.deepEqual(report[i],[0,'ACCEPTED']);
 }
 for(const [side,report] of shared.reports.entries()){
  assert.deepEqual(report.rows.filter(([name])=>name.startsWith('category')),
   [['category','ACCEPTED',null],['category-inverse','ACCEPTED',null]]);
  assert.deepEqual(report.rows.filter(([name])=>name.startsWith('dos')),side===0?
   [['dos','ACCEPTED',null],['dos-inverse','MCPD_REJECTED','01070295:3']]:
   [['dos','UNCLASSIFIED','1:UNEXPECTED'],['dos-inverse','UNCLASSIFIED','1:UNEXPECTED']]);
  assert.deepEqual(currentAPM[side][145],priorAPM[side][145]);
 }
 const filterText=readFileSync('test/rc91-ve-filter.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(filterText).digest('hex'),'cd2372b496f698950d9f1f942b021b081783ca8945bb848c2c34bda541a4d0f0');
 const filter=checkFilterReceipt(JSON.parse(filterText));
 assert.deepEqual(filter.profiles,['asm,ltm','apm,ltm']);
 assert.equal(filter.rollbackVerified,false);
 for(const [side,report] of filter.reports.entries()){
  assert.deepEqual(report.namespaces[0],['apm-url-filter',side?'OK':'UNEXPECTED']);
  assert.deepEqual(report.rows.slice(0,2),['filter','filter-inverse'].map(id=>side?
   [id,'ACCEPTED',null]:[id,'UNCLASSIFIED','1:UNEXPECTED']));
 }
 const wrongFilter=structuredClone(active);
 wrongFilter.results.find(g=>g.part===5).rows[0][151]=currentAPM[1][151];
 assert.throws(()=>checkActiveForecast(wrongFilter,frozen));
 assert.throws(()=>compare(wrongFilter,true));
 const misplaced=structuredClone(active);
 misplaced.results.find(g=>g.part===5).rows[1][145]=currentAPM[1][149];
 assert.throws(()=>checkActiveForecast(misplaced,frozen));
 assert.throws(()=>compare(misplaced,true));
 // Both VEs accepted the inactive/disabled policies. Only the ASM
 // inventory supports the modeled inverse. Never transfer it to APM.
 let asm=0;
 for(const [p,{rows}] of frozen.results.entries())for(const [i,r] of rows[0].entries()){
  if(!['ASM_INACTIVE','ASM_DISABLED'].includes(r[2]))continue;
  const current=active.results[p].rows;
  assert.deepEqual(current[0][i],['PASS','MODELED_PASS','STRICT_PASS']);
  assert.deepEqual(current[1][i],rows[1][i]);
  assert.equal(current[1][i][0],'REVIEW');
  asm++;
 }
 assert.equal(asm,22);
 const wrongProfile=structuredClone(active);
 const {rows}=wrongProfile.results.find(g=>g.part===3);
 rows[1][142]=rows[0][142];
 assert.throws(()=>checkActiveForecast(wrongProfile,frozen));
 assert.throws(()=>compare(wrongProfile,true));
 // A neighboring undeclared group member must not inherit the new inverse.
 const tampered=structuredClone(active);
 tampered.results.find(g=>g.part===5).rows[1][124]=currentAPM[1][123];
 assert.throws(()=>checkActiveForecast(tampered,frozen));
 assert.throws(()=>compare(tampered,true));
 for(const live of [false,true]){
  const {differences,unknown}=compare(active,live);
  assert.deepEqual([differences,unknown],[[],[]]);
 }
 // Both profiles rejected these four originals and the two measured
 // renames in each follow-up. Keep the original risk and diagnostic.
 for(const [part,positions] of [[2,[183,184]],[4,[31,35]],['variants',[47,48]],['followup',[47,48]]]){
  const prior=frozen.results.find(p=>p.part===part);
  const current=active.results.find(p=>p.part===part);
  for(const profile of [0,1])for(const slot of positions){
   const code=[184,48].includes(slot)?'FASTL4_CONFLICT':'HTTP2_TLS_COMPATIBILITY';
   assert.deepEqual(prior.rows[profile][slot],['REVIEW','REJECTION_RISK',code]);
   assert.deepEqual(current.rows[profile][slot],['FAIL','REJECTION_RISK','STRICT_FAILURE']);
  }
 }
});

test('all nine fresh paired groups match the forward assessments, preserving diagnostic changes',async()=>{
 const {validate}=await import('../scripts/rc88-native-live.mjs');
 const r=await validate();
 assert.equal(r.checks,3162);
 assert.deepEqual(r.diagnostics.map(({part,i,j})=>[part,i,j]),
  [[1,1,90],[2,0,132],[2,1,132],[4,0,152],[4,1,152],['variants',1,25]]);
 for(const row of r.diagnostics)assert.deepEqual([row.before,row.now].sort(),['01020036','01020056']);
});
