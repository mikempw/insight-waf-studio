// One controller guard, one serial stream per VE. Wait for both streams to
// settle before post-check, including when either SSH transport fails.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pairObserver} from './rc88-trial.mjs';
import {prepareFull,selectCases,recheck} from './ve-corpus.mjs';
import {forecasts,workerBytes} from './rc88-cross-trial.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const engine=()=>hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
const key=(n,i)=>'rc88-full-'+(i?'apm':'asm')+'-'+n;
export async function fullForecast(part){
 assert.ok(Number.isInteger(part)&&part>=0&&part<=6);
 await prepareFull();
 const rows=selectCases(key(part,0));
 assert.deepEqual(rows,selectCases(key(part,1)));
 return {part,inputs:hash(JSON.stringify(rows.map(r=>r.sha256))),...await forecasts(rows)};
}
export async function fullTrial(host,pins,sockets,anchor,args,part){
 const before=engine(),offline=await fullForecast(part);
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args);
 observe();
 const settled=await Promise.allSettled([0,1].map(async i=>{
  const [transport,binding]=bind(i);
  const result=await recheck(transport,key(part,i),binding);
  assert.equal(result.provisioned.join(','),binding.modules);
  assert.equal(result.unchanged,true);
  return result.rows.map(r=>[r.exit,r.status,...r.codes]);
 }));
 observe();
 assert.equal(engine(),before);
 assert.equal(hash(workerBytes()),offline.worker);
 assert.ok(settled.every(s=>s.status==='fulfilled'));
 const reports=settled.map(r=>r.value);
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-full',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,engine:before,...offline,
  evidence:hash(JSON.stringify(['rc88/full',before,offline,samples,reports])),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),reports,
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
