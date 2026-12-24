import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import data from '../public/qualification-data.mjs';
import {comparePlatform} from '../public/qualification.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {platform} from './rc40-platform.mjs';
import {singletons} from './rc46-platform.mjs';

const rows=data.rows.filter(r=>r.reviewAction==='platform');
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function inspect(input){
 worker.result=null;
 await worker.onmessage({data:input});
 return worker.result;
}

test('seven original platform holds replay separately from explicit recovery and no-op controls',async()=>{
 assert.equal(rows.length,7);
 assert.deepEqual(data.rows.filter(r=>r.platformExample),rows);
 const counts={PASS:0,OMIT:0,BLOCKED:0};
 for(const row of rows){
  const saved=structuredClone(row);
  const inputs=[];
  const {base,change,sha256}=row.platformExample;
  assert.equal(base,replayBase('17.5.1.6/0.0.25/'+row.modules));
  assert.equal(change,platform.find(f=>f.sha256===sha256).text);
  const result=await comparePlatform(row,input=>{
   inputs.push(input);
   return inspect(input);
  });
  const expected={mode:1,strict:true,base,network:'',change,target:'17.5.1.6'};
  const requests=[expected];
  let outcome='BLOCKED';
  if(row.omissionControl){
   outcome='OMIT';
   requests.push({...expected,base:base+change});
  }else if(row.baselineControl||row.effectiveControl){
   outcome='PASS';
   const [,before,,undo]=singletons.get(change.trim());
   const prior=change.split(' {')[0]+' { '+before+' }\n';
   const explicit={...expected,base:base+prior};
   requests.push(explicit,{...explicit,mode:9,target:expected.target+'\n'+undo+'\n'});
  }else assert.equal(change,'sys provision sslo { level nominal }\n');
  assert.deepEqual(inputs,requests);
  assert.deepEqual(result,{original:'REVIEW',alternative:outcome,deploymentEnabled:false});
  counts[outcome]++;
  assert.deepEqual(row,saved);
 }
 assert.deepEqual(counts,{PASS:4,OMIT:2,BLOCKED:1});
});

test('changed scope, fixture bytes, inverse, and contradicted worker reports cannot produce a replay result',async()=>{
 for(const row of rows){
  const first=change=>async input=>{
   const result=await inspect(input);
   if(input.base===row.platformExample.base)change(result);
   return result;
  };
  for(const mutate of [r=>r.modules='other',r=>r.build='0.0.26',r=>r.verdict='PASS',
    r=>r.platformExample.base+='\n',r=>r.platformExample.change+='\n']){
   const copy=structuredClone(row);
   mutate(copy);
   await assert.rejects(comparePlatform(copy,inspect));
  }
  for(const mutate of [r=>r.native_verified=true,r=>r.strict=false,r=>r.rollback_gate.verified=true,
    r=>r.change_report.sha256.baseline='wrong',r=>r.target_version='different']){
   await assert.rejects(comparePlatform(row,first(mutate)));
  }
  if(row.omissionControl){
   for(const bad of [r=>r.changes[0].action='modify',r=>r.generated_rollback.script='unexpected',
    r=>r.change_report.sha256.baseline='wrong']){
    await assert.rejects(comparePlatform(row,async input=>{
     const result=await inspect(input);
     if(input.base!==row.platformExample.base)bad(result);
     return result;
    }));
   }
  }else if(row.effectiveControl||row.baselineControl){
   const copy=structuredClone(row);
   (copy.effectiveControl??copy.baselineControl).undo+=' changed';
   await assert.rejects(comparePlatform(copy,inspect));
   for(const mutate of [r=>r.change_report.sha256.rollback='wrong',r=>r.rollback_gate.source='generated',
    r=>r.manual_rollback.matches_baseline=false,r=>r.manual_rollback.residual_objects.push('changed')]){
    await assert.rejects(comparePlatform(row,async input=>{
     const result=await inspect(input);
     if(input.mode===9)mutate(result);
     return result;
    }));
   }
  }else await assert.rejects(comparePlatform(row,first(r=>r.findings=[])));
 }
});
