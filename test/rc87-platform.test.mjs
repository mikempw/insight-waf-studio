import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {platformRemedies} from './rc87-platform.mjs';
import {platform} from './rc40-platform.mjs';
import {attachPlatform} from './rc47-evidence.mjs';
import {selectCases} from './ve-corpus.mjs';
import {replayBase} from './rc30-coverage.mjs';
import receipts from './rc46-recovery.json' with {type:'json'};

function setup(){
 const cases=new Map(),inputs=new Map();
 function add(action,modules,fixture){
  const id='17.5.1.6/0.0.25/'+modules+'/'+fixture.sha256;
  const item={version:'17.5.1.6',build:'0.0.25',modules,reviewAction:action,status:'ACCEPTED',
   rollback:0,verdict:'REVIEW',guidance:[],sources:[[action==='hardware'?'VCMP':'sample']]};
  const receipt=receipts.find(([key])=>key===id);
  if(receipt)item.nativeRecovery={method:receipt[1],objects:receipt[2]};
  inputs.set(id,fixture.text);
  cases.set(id,item);
 }
 for(const row of platform.filter(r=>['ntp','schedule','analytics','sslo'].includes(r.module))){
  add('platform','asm,ltm',row);
  if(row.module==='schedule')add('platform','asm,ltm,urldb',row);
  if(row.module==='sslo'){
   add('platform','asm,ltm,sslo',row);
   add('platform','asm,avr,cgnat,ltm,pem,sslo',row);
  }
 }
 attachPlatform(cases);
 for(const modules of ['apm,ltm','apm,asm,ltm'])add('credentials',modules,selectCases('apm-controls')[10]);
 add('hardware','asm,ltm',selectCases().find(f=>f.module==='vcmp'));
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 return {cases,inputs,worker};
}

test('three explicit platform baselines restore with generated and manual inverses while ten originals stay held',async()=>{
 const {cases,inputs,worker}=setup();
 const counts=await platformRemedies(cases,inputs,worker);
 assert.deepEqual(counts,{matched:3,residue:2,unchanged:2,credentials:2,hardware:1});
 for(const [id,item] of cases){
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.equal(item.guidance.length,1);
  assert.doesNotMatch(JSON.stringify(item),/admin-dn|password|@EPHEMERAL@|private-key/i);
  if(item.platformExercise?.outcome!=='matched'){
   assert.equal(item.baselineControl,undefined);
   continue;
  }
  const {original,undo}=item.baselineControl;
  const isNtp=original.startsWith('sys ntp ');
  assert.equal(undo,isNtp?'modify sys ntp servers none':'modify sys url-db download-schedule urldb status true');
  if(!isNtp)assert.match(item.guidance[0],/license/);
  const base=replayBase(id);
  for(const [prior,manual] of [
    ['',undo],[original,''],[original,undo+' extra'],[original,undo+'\n'+undo],
    [original.replace(/none|true/,'unknown'),undo]
  ]){
   worker.result=null;
   await worker.onmessage({data:{mode:9,strict:true,network:'',base:base+prior,
    change:inputs.get(id),target:item.version+'\n'+manual}});
   assert.equal(worker.result.native_verified,false);
   assert.notEqual(worker.result.status,'PASS');
   assert.equal(worker.result.rollback_gate.verified,false);
  }
 }
});

test('substituted inputs, contexts, outcomes and worker replies cannot publish controls',async()=>{
 for(const mutate of [
  ({cases},key)=>cases.get(key).modules='asm,ltm,sslo',
  ({inputs},key)=>inputs.set(key,inputs.get(key)+' '),
  ({cases},key)=>cases.get(key).platformExercise.outcome='unchanged',
  ({cases},key)=>cases.get(key).rollback=1,
  ({cases},key)=>cases.delete(key),
  ({worker})=>worker.onmessage=()=>{worker.result={status:'PASS',native_verified:true}},
  ({worker})=>{
   const run=worker.onmessage;
   worker.onmessage=async event=>{
    await run(event);
    if(worker.result.generated_rollback?.script)worker.result.generated_rollback.script='delete sys ntp';
   };
  }
 ]){
  const sample=setup();
  mutate(sample,sample.cases.keys().next().value);
  await assert.rejects(platformRemedies(sample.cases,sample.inputs,sample.worker));
  for(const row of sample.cases.values()){
   assert.equal(row.baselineControl,undefined);
   assert.deepEqual(row.guidance,[]);
  }
 }
});
