import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {affinityIndex} from '../scripts/rc91-affinity-index.mjs';
import {forecastHttp} from '../scripts/rc91-http-replay.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {dualUndo} from './rc29-network.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import published from '../public/rc91-affinity-data.mjs';
import {checkAffinityReceipt} from './rc91-protocol-trial.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
const current=read('test/rc91-ve-affinity.json');
const archive=read('test/rc30-ltm-traffic.json');
const receipt=checkAffinityReceipt(JSON.parse(current));
const vectors=affinityVectors();

test('bind both original command lists to current outcomes without inheriting historical traffic evidence',()=>{
 const {index,module,binding}=affinityIndex(current,archive);
 assert.deepEqual(index,published);
 assert.equal(module,read('public/rc91-affinity-data.mjs'));
 assert.equal(binding,sha(JSON.stringify(index)));
 assert.equal(index.receiptDigest,sha(current));
 assert.equal(index.historyDigest,sha(archive));
 assert.equal(index.validationOnly,true);
 assert.equal(index.unchanged,true);
 assert.equal(index.status,'HOLD');
 for(const flag of ['rollbackVerified','trafficVerified','historicalBuildVerified','baselineVerified','reentryAuthorized','deploymentEnabled','eligible','nativeVerified'])assert.equal(index[flag],false);
 const {source,fast}=index.history;
 assert.deepEqual(source.initial.sources,[[12,0],[12,0]]);
 assert.equal(source.sample.records,4);
 assert.deepEqual(source.sample.sources,[[12,0],[12,0],[0,12],[0,12]]);
 assert.deepEqual(fast.sample.sources,[[7,5],[6,6]]);
 assert.notEqual(source.fixtureSha256,fast.fixtureSha256);
 assert.equal(source.undoSha256,fast.undoSha256);
 assert.throws(()=>affinityIndex(current,archive.replace('"requests": 24','"requests": 25')));
 assert.throws(()=>affinityIndex(current.replace('ACCEPTED','INCONCLUSIVE')));
 for(const flag of ['rollbackVerified','trafficVerified','deploymentEnabled'])
  assert.throws(()=>checkAffinityReceipt({...receipt,[flag]:true}));
});

test('every rejected batch has a distinct, paired accepted comparison with the same network and backend',()=>{
 const byId=new Map(vectors.map(r=>[r.id,r.commands]));
 const {repairs,rows}=published;
 const rejected=[];
 for(const [i,{id,commands}] of vectors.entries()){
  const [name,n,bucket,,pair]=rows[sha(commands.join('\n'))];
  assert.equal(name,id);
  assert.equal(n,commands.length);
  receipt.reports.forEach((report,j)=>{
   const [label,status,reason]=report[i];
   assert.equal(label,id);
   assert.equal(bucket,{ACCEPTED:'A',MCPD_REJECTED:'R'}[status]);
   assert.deepEqual(pair[j],[bucket,reason,null]);
  });
  if(bucket==='A')continue;
  rejected.push(id);
  const {alternative,reason}=repairs[id];
  const other=byId.get(alternative);
  assert.ok(reason.length>25);
  assert.deepEqual(commands.slice(0,7),other.slice(0,7));
  assert.notDeepEqual(commands,other);
  assert.equal(other.length,8);
  assert.equal(rows[sha(other.join('\n'))][2],'A');
 }
 assert.deepEqual(Object.keys(repairs).sort(),rejected.sort());
});

test('retain the pretrial forecasts and compare current strict predictions to both devices',async()=>{
 const raw=read('test/rc91-affinity-plan.json');
 assert.equal(sha(raw),'6021cdb94af47a9c6495c38b57ca6f8cd820e1acea3b0d0af9fa60b688437fd2');
 const original=JSON.parse(raw),model=await forecastHttp(false,'affinity');
 assert.equal(model.fixture,receipt.vectorDigest);
 assert.equal(original.fixture,model.fixture);
 assert.equal(model.baseline,original.baseline);
 assert.equal(model.rows.length,40);
 const counts={correct:0,wrong:0,unknown:0};
 for(const [i,row] of model.rows.entries()){
  const {id,commands}=vectors[i];
  assert.equal(row.id,id);
  assert.equal(row.proposal,sha(commands.join('\n')));
  const prior=original.rows[i];
  assert.equal(prior.proposal,row.proposal);
  if(id.endsWith('-combined'))assert.deepEqual(row.inverse,{verified:true,status:'PASS'});
  for(const report of receipt.reports){
   const [label,status]=report[i];
   assert.equal(label,id);
   const prediction={ACCEPTED:'ACCEPTANCE_POSSIBLE',MCPD_REJECTED:'REJECTION_RISK'}[status];
   counts[prior.prediction==='UNKNOWN'?'unknown':prior.prediction===prediction?'correct':'wrong']++;
   assert.equal(row.prediction,prediction,id);
   if(status==='MCPD_REJECTED')assert.notEqual(row.status,'PASS',id);
   else assert.notEqual(row.status,'FAIL',id);
  }
 }
 assert.deepEqual(counts,{correct:22,wrong:4,unknown:54});
});

test('lab forecasts require a coherent finding and matching complete transcript',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 for(const base of [labBase,labBase+'# external inventory\n']){
  for(const id of ['normal-absent','tcp-cookie','normal-fallback','normal-two','fast-source']){
   const change=vectors.find(v=>v.id===id).commands.join('\n');
   await ctx.onmessage({data:{mode:7,base,change,target:'17.5.1.6',network:'',strict:true}});
   const r=ctx.report;
   assert.equal(await tmshForecast(r,base,change),base===labBase?'REJECTION_RISK':'UNKNOWN',id);
   assert.equal(await tmshForecast(r,base,change+' '),'UNKNOWN',id);
   r.steps[0].line=4;
   assert.equal(await tmshForecast(r,base,change),'UNKNOWN',id);
   r.steps[0].line=1;
   r.findings[0].object='ltm virtual /Common/other';
   assert.equal(await tmshForecast(r,base,change),'UNKNOWN',id);
  }
 }
});

test('every accepted listener restores under the separate inverse and fails each omitted delete',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 let checked=0;
 for(const [i,{id,commands}] of vectors.entries()){
  if(!receipt.reports.every(report=>report[i][1]==='ACCEPTED'))continue;
  const change=commands.join('\n');
  for(let skip=-1;skip<dualUndo.length;skip++){
   const undo=dualUndo.filter((_,j)=>j!==skip).join('\n');
   await ctx.onmessage({data:{mode:8,base:labBase,change,target:'17.5.1.6\n'+undo,network:'',strict:true}});
   const r=ctx.report;
   assert.equal(r.change_report.sha256.rollback,sha(undo),id);
   assert.equal(r.rollback_gate.source,'supplied');
   assert.equal(r.manual_rollback.matches_baseline,skip<0,id);
   assert.equal(r.rollback_gate.verified,skip<0,id);
   assert.equal(r.status,skip<0?'PASS':'FAIL',id);
   if(skip>=0)assert.ok(r.manual_rollback.residual_objects.includes(dualUndo[skip].slice(7)),id);
   checked++;
  }
 }
 assert.equal(checked,90);
});
