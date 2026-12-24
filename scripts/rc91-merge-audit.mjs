// Replay the paired receipts and the additional historical provisioning
// profiles. This script reads synthetic fixtures only and has no live mode.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {parts} from './rc88-native-evidence.mjs';
import {checkRecorded} from './rc88-predict.mjs';
import {fullForecast} from '../test/rc88-full-trial.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindPrediction} from '../public/rc88-native.mjs';
import {mergeForecast} from '../public/rc91-merge-forecast.mjs';
import index from '../public/rc88-mcpd-index.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const target='17.5.1.6',profiles=['asm,ltm','apm,ltm'];
function worker(file){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/'+file,'utf8'),ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
}
function cli(inputs){
 const path=join(process.env.CARGO_TARGET_DIR??'offline/validation/target','release/studio-validation');
 const child=spawnSync(path,[],{input:inputs.map(x=>JSON.stringify(x)).join('\n')+'\n',
  timeout:60000,maxBuffer:16*1024*1024,encoding:'utf8'});
 assert.equal(child.status,0,'Build offline/validation in release mode before using --native');
 const rows=child.stdout.trimEnd().split('\n').map(row=>JSON.parse(row));
 assert.equal(rows.length,inputs.length);
 return rows;
}
export function classify(prediction,observed){
 if(observed==='ACCEPTED')return ['MODELED_PASS','ACCEPTANCE_POSSIBLE'].includes(prediction);
 if(['MONITOR_WARNING','APM_LOG_WARNING'].includes(observed))return prediction==='WARNING_RISK';
 if(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(observed))return prediction==='REJECTION_RISK';
 return false;
}
export async function mergeAudit(native=false){
 await prepareFull();
 const predict=worker('rc88-native-worker.js'),verify=worker('offline-worker.js');
 const groups=new Map(),declarations=new Map(),seen=new Set(),skipped=[];
 const engine=hash(readFileSync('offline/bin/rc88/bigip-offline'));
 for(const part of parts){
  const receipt=JSON.parse(readFileSync('test/rc88-native-live-'+part+'.json'));
  checkRecorded(receipt,engine,await fullForecast(part));
  const rows=selectCases('rc88-full-asm-'+part);
  for(const [j,{text,sha256}] of rows.entries()){
   assert.equal(hash(text),sha256);
   declarations.set(sha256,text);
   for(const [i,profile] of profiles.entries()){
    if(!groups.has(profile))groups.set(profile,[]);
    groups.get(profile).push({change:text,sha256,observed:receipt.reports[i][j][1]});
   }
  }
 }
 for(const [version,build,profile,sha256,baseline,template,observed] of index.rows){
  if(profiles.includes(profile))continue;
  assert.equal(version,target);
  assert.equal(build,'0.0.25');
  if(observed==='INCONCLUSIVE'){skipped.push(profile);continue}
  assert.equal(hash(modeledBaseline(profile)),baseline);
  const change=declarations.get(sha256);
  assert.equal(hash(change),sha256);
  assert.equal(change.includes('@EPHEMERAL@'),template);
  if(!groups.has(profile))groups.set(profile,[]);
  groups.get(profile).push({change,sha256,observed});
 }
 const summary={source:'RECORDED_VE_REPLAY',native,profiles:{},combinations:{},total:0,templates:0,
  uniqueDeclarations:declarations.size,missingFromProfile:0,skipped,differences:[],unknown:[],
  deploymentEnabled:false,rollbackVerified:false};
 for(const [profile,rows] of groups){
  const base=modeledBaseline(profile);
  const inputs=rows.map(({change})=>({base,change,target}));
  const answers=native?cli(inputs):null;
  const totals=summary.profiles[profile]={total:rows.length,accepted:0,rejected:0,warnings:0};
  for(const [j,{change,sha256,observed}] of rows.entries()){
   const key=profile+'/'+sha256;
   assert.ok(!seen.has(key),'Duplicate profile/declaration');
   seen.add(key);
   const candidate=await predict(inputs[j]);
   if(native)assert.deepEqual(candidate,answers[j]);
   const tx=await verify({...inputs[j],mode:1,network:'',strict:true});
   assert.equal(candidate.baseline,hash(base));
   assert.equal(candidate.proposal,sha256);
   assert.equal(tx.status,candidate.strict);
   const context=await mergeForecast(tx,base,change,profile);
   assert.ok(context,'Unbound merge report '+key);
   if(tx.status==='REVIEW')assert.ok(bindPrediction(tx,candidate));
   const {prediction}=candidate.result;
   if(prediction==='UNKNOWN')summary.unknown.push(key);
   else if(!classify(prediction,observed))summary.differences.push({key,observed,prediction});
   if(observed==='ACCEPTED')totals.accepted++;
   else if(observed.endsWith('_WARNING'))totals.warnings++;
   else if(observed.endsWith('_REJECTED'))totals.rejected++;
   else assert.fail('Unclassified observation');
   if(change.includes('@EPHEMERAL@'))summary.templates++;
   if(context.missing.length)summary.missingFromProfile++;
   const combination=context.kinds.join('+')||'unclassified';
   summary.combinations[combination]=(summary.combinations[combination]??0)+1;
   summary.total++;
  }
 }
 return summary;
}

if(import.meta.main){
 assert.ok(process.argv.length===2||process.argv.length===3&&process.argv[2]==='--native');
 const result=await mergeAudit(process.argv.length===3);
 console.log(JSON.stringify(result,null,2));
 if(result.unknown.length||result.differences.length||result.skipped.length)process.exitCode=1;
}
