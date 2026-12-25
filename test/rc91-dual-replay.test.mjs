import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dualIndex} from '../scripts/rc91-dual-index.mjs';
import {forecastHttp} from '../scripts/rc91-http-replay.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import published from '../public/rc91-dual-data.mjs';
import {dualUndo} from './rc29-network.mjs';
import {checkDualReceipt} from './rc91-protocol-trial.mjs';
import {recovered} from './rc32-recovery.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
const current=read('test/rc91-ve-dual.json');
const archive=read('test/rc32-traffic.json');
const receipt=checkDualReceipt(JSON.parse(current));
const vectors=dualVectors();

test('retain failed IPv6 timing and subsequent paired recovery probes without granting verification',()=>{
 const {index,module,binding}=dualIndex(current,archive);
 assert.deepEqual(index,published);
 assert.equal(module,read('public/rc91-dual-data.mjs'));
 assert.equal(binding,sha(JSON.stringify(index)));
 assert.equal(index.receiptDigest,sha(current));
 assert.equal(index.historyDigest,sha(archive));
 assert.equal(index.validationOnly,true);
 assert.equal(index.unchanged,true);
 assert.equal(index.status,'HOLD');
 for(const flag of ['rollbackVerified','trafficVerified','historicalBuildVerified','baselineVerified','reentryAuthorized','deploymentEnabled','eligible','nativeVerified'])assert.equal(index[flag],false);
 const {four,six}=index.history;
 assert.deepEqual(four.sample.samples,['AAAAAAAA','BBBBBBBB','AAAAAAAA']);
 assert.equal(six.initial.failedAtSeconds,18);
 assert.equal(six.initial.samples.at(-1),'AABAAAAB');
 assert.deepEqual(six.sample.probes.map(p=>p.seconds),[5,11,16,21]);
 assert.equal(recovered(six.sample.probes.slice(0,3)),false);
 assert.equal(recovered(six.sample.probes),true);
 assert.notEqual(four.fixtureSha256,six.fixtureSha256);
 assert.equal(four.undoSha256,six.undoSha256);
 assert.throws(()=>dualIndex(current,archive.replace('AABAAAAB','AAAAAAAA')));
 assert.throws(()=>dualIndex(current.replace('ACCEPTED','INCONCLUSIVE')));
 for(const flag of ['rollbackVerified','trafficVerified','deploymentEnabled'])
  assert.throws(()=>checkDualReceipt({...receipt,[flag]:true}));
});

test('the original priority forecast and the corrected model are compared to both real command transcripts',async()=>{
 const raw=read('test/rc91-dual-plan.json');
 assert.equal(sha(raw),'addc7efc123abc6c0152677048ed9adf6dac5fd030de80a310ad37e119e6091c');
 const original=JSON.parse(raw),model=await forecastHttp(false,'dual');
 assert.equal(model.fixture,receipt.vectorDigest);
 assert.equal(original.fixture,model.fixture);
 assert.equal(model.baseline,original.baseline);
 assert.equal(model.rows.length,44);
 const counts={correct:0,wrong:0,unknown:0};
 const rejected=[];
 const rows=published.rows,byId=new Map(vectors.map(r=>[r.id,r.commands]));
 for(const [i,row] of model.rows.entries()){
  const {id,commands}=vectors[i];
  assert.equal(row.id,id);
  assert.equal(row.proposal,sha(commands.join('\n')));
  const prior=original.rows[i];
  assert.equal(prior.proposal,row.proposal);
  const [name,n,bucket,,pair]=rows[row.proposal];
  assert.equal(name,id);
  assert.equal(n,commands.length);
  if(id.endsWith('-combined'))assert.deepEqual(row.inverse,{verified:true,status:'PASS'});
  for(const [j,report] of receipt.reports.entries()){
   const [label,status,code]=report[i];
   assert.equal(label,id);
   assert.equal(bucket,{ACCEPTED:'A',MCPD_REJECTED:'R'}[status],id);
   assert.deepEqual(pair[j],[bucket,code,null]);
   const prediction={ACCEPTED:'ACCEPTANCE_POSSIBLE',MCPD_REJECTED:'REJECTION_RISK'}[status];
   counts[prior.prediction==='UNKNOWN'?'unknown':prior.prediction===prediction?'correct':'wrong']++;
   assert.equal(row.prediction,prediction,id);
   if(status==='MCPD_REJECTED')assert.notEqual(row.status,'PASS',id);
   else assert.notEqual(row.status,'FAIL',id);
  }
  if(bucket==='R'){
   rejected.push(id);
   const {alternative,reason}=published.repairs[id];
   const alt=byId.get(alternative);
   assert.ok(reason.length>25);
   assert.equal(alternative.split('-')[0],id.split('-')[0]);
   assert.equal(alt.length,8);
   assert.equal(rows[sha(alt.join('\n'))][2],'A');
  }
 }
 assert.deepEqual(Object.keys(published.repairs).sort(),rejected.sort());
 assert.deepEqual(counts,{correct:66,wrong:6,unknown:16});
});

test('a virtual address finding must belong to the real command on the modeled inventory',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 for(const base of [labBase,labBase+'# external inventory\n']){
  for(const id of ['four-source-bits','six-source-bits','four-network-bits','six-network-bits','six-duplicate-node']){
   const change=vectors.find(v=>v.id===id).commands.join('\n');
   await ctx.onmessage({data:{mode:7,base,change,target:'17.5.1.6',network:'',strict:true}});
   const r=ctx.report;
   assert.equal(await tmshForecast(r,base,change),base===labBase?'REJECTION_RISK':'UNKNOWN',id);
   assert.equal(await tmshForecast(r,base,change+' '),'UNKNOWN',id);
   r.findings[0].object='ltm virtual /Common/other';
   assert.equal(await tmshForecast(r,base,change),'UNKNOWN',id);
  }
 }
});

test('replay all accepted priority command inverses and every omitted delete',async t=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 let checked=0,held=0;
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
   assert.equal(r.rollback_gate.verified,skip<0&&r.forward_status==='PASS',id);
   if(skip>=0){
    assert.equal(r.status,'FAIL',id);
    assert.ok(r.manual_rollback.residual_objects.includes(dualUndo[skip].slice(7)),id);
    checked++;
   }else if(!r.rollback_gate.verified)held++;
  }
 }
 assert.equal(checked,26*8);
 t.diagnostic(checked+' omissions failed. '+held+' full inverses held for service review.');
});
