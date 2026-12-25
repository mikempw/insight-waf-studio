import test from 'node:test';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readObservation,predict,comparePart,profiles} from '../scripts/rc91-matrix.mjs';
import {edgeCases} from './rc91-edge-cases.mjs';
import {privateCases} from './rc91-private-cases.mjs';
import {bindingsCases} from './rc91-bindings-cases.mjs';
import {bindingsExamples} from '../public/rc91-bindings-examples.mjs';
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {privateExamples} from '../public/rc91-private-examples.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {predict as advisory} from './rc91-paired-services.mjs';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');

for(const [part,examples,corpus,pin,misses,unknown,counts] of [
 ['edge',edgeExamples,edgeCases,'ce573c92dec9d701333ef0098dd078cda35e4e734fad0e58d8fa9b7934626026',4,90,{ACCEPTED:76,MCPD_REJECTED:66,SYNTAX_REJECTED:6}],
 ['private',privateExamples,privateCases,'628b07dcdf55f15d8e84c7119ee0bd80d9d7b078789b51f7cda7730e4f648fa8',0,72,{ACCEPTED:54,MCPD_REJECTED:42,SYNTAX_REJECTED:6}],
 ['bindings',bindingsExamples,bindingsCases,'a81c8b25cf4e2a1c89ff60d0f2d35f810cbad136e8bbb301a660e95ddb87f5b1',34,10,{ACCEPTED:44,MCPD_REJECTED:24}]
]){
test(part+' declarations reject substitutions and incomplete receipts',async()=>{
 await prepareFull();
 const cases=corpus();
 assert.throws(()=>corpus([]));
 assert.throws(()=>examples([]));
 const capture=cases.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
 for(const mode of ['asm','apm']){
  const key='rc88-full-'+mode+'-'+part;
  assert.equal(parseCorpus(capture,key).rows.length,cases.length);
  assert.throws(()=>parseCorpus(capture.replace('UNCHANGED',''),key));
  assert.throws(()=>parseCorpus(capture.replace(cases[0].sha256,cases[1].sha256),key));
 }
});

test(part+' both VE receipts agree with corrected forecasts and every reference alternative',async()=>{
 const record=await readObservation(part);
 const raw=read('rc91-'+part+'-merge-plan.json');
 assert.equal(createHash('sha256').update(raw).digest('hex'),pin);
 const prior=comparePart(JSON.parse(raw).results[0],record);
 assert.equal(prior.disagreements.length,misses);
 assert.equal(prior.strictConflicts.length,0);
 assert.equal(prior.unknown.length,unknown);
 const current=(await predict([part])).results[0];
 assert.deepEqual(comparePart(current,record),{
  counts,unknown:[],disagreements:[],strictConflicts:[]
 });
 const rows=examples();
 for(const [p,observed] of record.reports.entries()){
  const model=current.rows[p];
  for(const [i,row] of rows.entries()){
   const decision=observed[i][1];
   assert.notEqual(model.strict[i],'P',row.id);
   if(decision==='ACCEPTED')assert.equal(model.strict[i],'R',row.id);
   if(row.repair===null){
    assert.equal(decision,'ACCEPTED',row.id);
    continue;
   }
   const replacement=rows.findIndex(r=>r.id===row.repair&&r.group===row.group);
   assert.ok(replacement>=0&&replacement!==i,row.id);
   assert.equal(observed[replacement][1],'ACCEPTED',row.id);
   assert.equal(model.forecast[replacement],'A',row.id);
  }
 }
});

test(part+' unrecorded object names and host addresses retain advice without inheriting VE evidence',async()=>{
 const rows=examples();
 const target='17.5.1.6';
 for(const modules of profiles){
  const base=modeledBaseline(modules);
  for(const row of rows){
   const change=row.text.replaceAll(/edge91|orders91|bind91/g,'west_office').replaceAll('west_office.example','office.example')
    .replaceAll('192.0.2.111','192.0.2.17').replaceAll('203.0.113.53','203.0.113.63');
   const before=await advisory({base,target,change:row.text});
   const synthetic=await advisory({base,target,change});
   assert.notEqual(synthetic.proposal,before.proposal);
   assert.equal(synthetic.result.prediction,before.result.prediction,row.id);
   assert.equal(synthetic.nativeVerified,false);
   assert.equal(synthetic.eligible,false);
   assert.equal(synthetic.deploymentEnabled,false);
  }
 }
});
}

test('declaration order changes the captured verdict but every missing attachment still blocks',async()=>{
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 const record=await readObservation('bindings');
 for(const [p,modules] of profiles.entries()){
  const base=modeledBaseline(modules);
  for(const [i,{id,text:change}] of bindingsExamples().entries()){
   const listeners=change.split('\n').filter(line=>line.startsWith('ltm virtual '));
   assert.equal(listeners.length,3);
   const unresolved=listeners.filter(line=>!line.includes('-policy /Common/bind91_filter '));
   assert.equal(record.reports[p][i][1],unresolved.includes(listeners[0])?'MCPD_REJECTED':'ACCEPTED',id);
   ctx.tx=null;
   await ctx.onmessage({data:{mode:1,target:'17.5.1.6',base,change,strict:true,network:''}});
   assert.deepEqual(ctx.tx.findings.filter(f=>f.code==='AFM_POLICY_REFERENCE').map(f=>f.object).sort(),
    unresolved.map(line=>line.split(' {')[0]).sort(),id);
   assert.equal(ctx.tx.change_report.decision,'BLOCK');
   assert.equal(ctx.tx.rollback_gate.verified,false);
  }
 }
});
