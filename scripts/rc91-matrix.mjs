import {compareForecasts,checkAccepted,inverseProof} from './rc91-review-baseline.mjs';
import {coverageParts} from '../test/rc91-triple-coverage.mjs';
// Recompute forward predictions without accessing appliance results, then
// compare to a separate set of dated, paired verify-merge observations.
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {fullForecast} from '../test/rc88-full-trial.mjs';
import {checkRecorded} from './rc88-predict.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
const hash=v=>digest(JSON.stringify(v));
export const profiles=['asm,ltm','apm,ltm'];
export const parts=[0,1,2,3,4,5,6,'pairs','controls','stacks','constraints','variants','followup','transport'];
export const supportedParts=[...parts,'remedies','state','triples','links','contexts','listeners','explicit','selection','tiers','weights','routes','waf','guards','firewall','persistence','derived','snat','translations','novel','holdout','repairs','sites','queries','access','accessfix','accessprobe','affinity','dual','edge','private','bindings','health','probes','cadence','limits','sni','tlsstack','tlsfix','hostnames','tlsparent','tlssequence','h2','h2mode','h2router','h2extra','dnswafcustom','iroutes','iroutecustom','gateways','gatewaycustom','vsix','vsixcustom','adminflags','statuswords','httpproxy','httpmore','httpchains','httpoptions','cookiemore','cookielimits','cookieprofile','sourcemore','sourcemask','failmore','failover','methodmore','methodguard','methods','firefix','fireports','dnswaf','fastpath','fpcontrol','ceilings','aclmerge','filter',...coverageParts];
const load=name=>JSON.parse(readFileSync(name,'utf8'));
function worker(name){
 const source=readFileSync('public/'+name,'utf8').replaceAll('\r\n','\n');
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(source,ctx);
 return {digest:digest(source),run:async data=>{
  ctx.result=null;
  await ctx.onmessage({data});return structuredClone(ctx.result);
 }};
}

const classes=new Map([['MODELED_PASS','A'],['ACCEPTANCE_POSSIBLE','A'],['REJECTION_RISK','R'],
 ['WARNING_RISK','W'],['UNKNOWN','?']]);
const buckets=new Map([['ACCEPTED','A'],['MCPD_REJECTED','R'],['INPUT_REJECTED','R'],
 ['SYNTAX_REJECTED','R'],['APM_LOG_WARNING','W'],['MONITOR_WARNING','W']]);
export async function predict(partsToRun,native=false){
 await prepareFull();
 const forecast=worker('rc88-native-worker.js'),strict=worker('offline-worker.js');
 const results=[];
 for(const part of partsToRun){
  // These two pinned projections reuse existing inputs. They must never be
  // counted as new catalogue groups by the index or progress audit.
  assert.ok(supportedParts.includes(part)||part==='fwattached'||part==='fwother');
  const fixtures=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(fixtures,selectCases('rc88-full-apm-'+part));
  const rows=[];
  for(const modules of profiles){
   const base=modeledBaseline(modules),full=[];
   const inputs=fixtures.map(({text:change})=>({base,change,target:'17.5.1.6'}));
   let cli=null;
   if(native){
    const exe=join(process.env.CARGO_TARGET_DIR??'offline/validation/target','release/studio-validation');
    const c=spawnSync(exe,[],{input:inputs.map(x=>JSON.stringify(x)).join('\n')+'\n',encoding:'utf8',maxBuffer:8*1024*1024,timeout:90000});
    assert.equal(c.status,0);
    cli=c.stdout.trimEnd().split('\n').map(x=>JSON.parse(x));assert.equal(cli.length,fixtures.length);
   }
   for(const [i,input] of inputs.entries()){
    const tx=await strict.run({...input,mode:1,strict:true,network:''});
    const side=profiles.indexOf(modules);
    if(inverseProof(part,i)?.[2]&(1<<side))checkAccepted(part,i,side,tx);
    const output=await forecast.run(input);
    if(cli)assert.deepEqual(output,cli[i]);
    assert.equal(output.baseline,digest(base));
    assert.equal(output.proposal,fixtures[i].sha256);
    assert.equal(output.strict,tx.status);
    assert.equal(output.nativeVerified,false);
    assert.equal(output.deploymentEnabled,false);
    assert.equal(output.eligible,false);
    assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
    assert.equal(tx.native_verified,false);
    assert.equal(tx.strict,true);
    assert.equal(tx.change_report.sha256.baseline,output.baseline);
    assert.equal(tx.change_report.sha256.proposal,output.proposal);
    assert.deepEqual(output.findings,tx.findings.map(f=>f.code));
    if(tx.status!=='FAIL'){
     const verdict=bindForward(tx,output);
     assert.ok(verdict);
     if(tx.status==='PASS')assert.equal(verdict.prediction,'MODELED_PASS','A strict pass cannot rely on a rejection override');
     else assert.equal(verdict.blocked,true);
    }else{
     assert.equal(output.result.prediction,'REJECTION_RISK');
     assert.equal(bindForward(tx,output),null);
    }
    assert.ok(classes.has(output.result.prediction));
    full.push([output.strict,classes.get(output.result.prediction),output.result.code]);
   }
   rows.push({strict:full.map(([status])=>status[0]).join(''),forecast:full.map(r=>r[1]).join(''),digest:hash(full)});
  }
  results.push({part,inputs:hash(fixtures.map(f=>f.sha256)),rows});
 }
 return {strict:strict.digest,worker:forecast.digest,profiles,results};
}

// Existing forecasts were frozen before the linked rollback fix. Match
// both engine identities independently and compare every original result.
export function verifyTriplePlan(current,saved){
 assert.equal(current.strict,'d217d2c27c106a884d8602011edc3c22ae07c46f6583da7292e48bc2b7bfc98e');
 assert.equal(current.worker,'8375b838efb5707de7a2d491b1fd912faaf18f4baf93aa0c21016c3153889b12');
 assert.equal(saved.strict,'762f1569fa857ef60e1b7921b29b8113a7a4cdf68434df9fffdb058ca522a8e7');
 assert.equal(saved.worker,'cda229a77e3a646bea13654a1b275359ccce5d355dff5ba22974b6c0a4c7e63f');
 assert.deepEqual(current.profiles,saved.profiles);
 assert.equal(current.results.length,saved.results.length);
 for(const [i,previous] of saved.results.entries())compareForecasts(previous,current.results[i]);
}

export async function readObservation(part){
 assert.ok(supportedParts.includes(part));
 const record=load('test/rc91-ve-matrix-'+part+'.json');
 const reference=await fullForecast(part);
 checkRecorded(record,digest(readFileSync('offline/bin/rc88/bigip-offline')),reference);
 assert.ok(record.finished<=Date.now());
 if(Number.isInteger(part)||['variants','followup'].includes(part)){
  const prior=load('test/rc88-native-live-'+part+'.json');
  assert.ok(record.started>prior.finished&&record.evidence!==prior.evidence);
 }
 return record;
}

export function comparePart(prediction,record){
 assert.equal(prediction.part,record.part);
 assert.equal(prediction.inputs,record.inputs);
 assert.equal(prediction.rows.length,2);
 assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
 assert.equal(record.unchanged,true);
 assert.equal(record.validationOnly,true);
 assert.equal(record.deploymentEnabled,false);
 const counts={},unknown=[],disagreements=[],strictConflicts=[];
 for(const [p,{forecast,strict,overrides=[]}] of prediction.rows.entries()){
  assert.equal(forecast.length,record.reports[p].length);
  assert.equal(strict.length,forecast.length);
  for(const [ordinal,[,status]] of record.reports[p].entries()){
   const expected=buckets.get(status),actual=forecast[ordinal];
   counts[status]=(counts[status]??0)+1;
   const locator=[record.part,p,ordinal,status,actual];
   // Older frozen plans recorded separate rejection overrides. Active
   // predictions must already agree at the strict layer for these cases.
   const conflict=strict[ordinal]==='P'&&expected!=='A';
   if(conflict)strictConflicts.push(locator);
   if(!expected||!['A','W','R'].includes(actual))unknown.push(locator);
   else if(expected!==actual||(conflict&&!(actual==='R'&&overrides.includes(ordinal))))disagreements.push(locator);
  }
 }
 return {counts,unknown,disagreements,strictConflicts};
}

export async function audit(partsToRun=parts,native=false){
 const current=await predict(partsToRun,native),seen=new Set(),details=[];
 const totals={};let unknown=0,disagreements=0;
 for(const prediction of current.results){
  const record=await readObservation(prediction.part);
  assert.ok(!seen.has(record.evidence));
  seen.add(record.evidence);
  const result=comparePart(prediction,record);
  assert.deepEqual(result.strictConflicts,[]);
  for(const [status,n] of Object.entries(result.counts))totals[status]=(totals[status]??0)+n;
  unknown+=result.unknown.length;
  disagreements+=result.disagreements.length;
  details.push({part:record.part,started:record.started,finished:record.finished,...result});
 }
 return {totals,unknown,disagreements,details};
}
if(import.meta.main){
 const [action,...keys]=process.argv.slice(2);
 const selected=keys.length?keys.map(k=>supportedParts.find(p=>String(p)===k)):parts;
 assert.ok(selected.every(p=>supportedParts.includes(p))&&new Set(selected).size===selected.length);
 if(action==='--plan'){
  const result=await predict(selected,true);
  writeFileSync('test/rc91-forward-plan.json',JSON.stringify(result,null,2)+'\n',{flag:'wx'});
 }else{
  assert.ok(action==='--native'||action==='--wasm');
  const report=await audit(selected,action==='--native');
  console.log(JSON.stringify(report,null,2));
  if(report.unknown||report.disagreements)process.exitCode=1;
 }
}
