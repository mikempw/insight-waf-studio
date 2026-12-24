// Fixed validation-only comparison. Preserve disagreement even when the
// second profile lacks a module. Only status tokens and codes leave the lab.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {selectCases,recheck} from './ve-corpus.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {modelPredictions} from './rc88-prediction-trial.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const keys=['rc88-cross-asm','rc88-cross-apm'];
const modules=['asm,ltm','apm,ltm'];
export const inputs=()=>selectCases(keys[0]);
export const inputDigest=()=>hash(JSON.stringify(inputs().map(r=>r.sha256)));
export const workerBytes=()=>readFileSync('test/recorded-rc88/offline-worker.js','utf8').replaceAll('\r\n','\n');
export async function forecasts(cases=inputs()){
 const src=workerBytes(),worker={TextDecoder,TextEncoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(src,worker);
 const rows=[];
 for(const profile of modules){
  const base=modeledBaseline(profile),predictions=[];
  for(const {sha256,text:change} of cases){
   worker.result=null;
   await worker.onmessage({data:{mode:1,base,change,network:'',target:'17.5.1.6',strict:true}});
   const tx=worker.result;
   assert.equal(tx.native_verified,false);
   assert.equal(tx.strict,true);
   assert.equal(tx.change_report.sha256.proposal,sha256);
   assert.equal(tx.change_report.sha256.baseline,hash(base));
   assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
   assert.ok(['PASS','FAIL','REVIEW'].includes(tx.status));
   predictions.push(tx.status);
  }
  rows.push(predictions);
 }
 return {worker:hash(src),predictions:rows};
}
export async function crossTrial(host,pins,sockets,anchor,args){
 const model=modelPredictions(),offline=await forecasts();
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args),reports=[];
 observe();
 for(const [i,key] of keys.entries()){
  const [transport,binding]=bind(i);
  let result;
  try{result=recheck(transport,key,binding)}finally{observe()}
  assert.equal(result.provisioned.join(','),modules[i]);
  assert.equal(result.unchanged,true);
  reports.push(result.rows.map(r=>[r.exit,r.status,...r.codes]));
 }
 assert.equal(hash(workerBytes()),offline.worker);
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-cross',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,inputs:inputDigest(),engine:model.engine,...offline,
  evidence:hash(JSON.stringify(['rc88/cross',model,offline,samples,reports])),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),reports,
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
