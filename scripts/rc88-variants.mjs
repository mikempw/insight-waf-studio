// Fix forecasts before contacting either VE. Only the synthetic name changes.
// A missing warning or an abstention is not evidence of acceptance.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {selectCases} from '../test/ve-corpus.mjs';
import {fullForecast} from '../test/rc88-full-trial.mjs';
import {workerBytes} from '../test/rc88-cross-trial.mjs';
import {preflight} from '../public/rc88-preflight.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {compareNames} from '../public/rc88-name-comparison.mjs';
import data from '../public/rc88-full-data.mjs';
import {checkRecorded} from './rc88-predict.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const stable=x=>JSON.stringify(x,null,2)+'\n';
const stored='test/rc88-variant-forecasts.json';
const engine=hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
export async function predictVariants(followup=false){
 const part=followup?'followup':'variants';
 const full=await fullForecast(part);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const predictions=[];
 for(const [i,modules] of data.profiles.entries()){
  const base=modeledBaseline(modules),results=[];
  for(const [j,{text:change,sha256}] of selectCases('rc88-full-asm-'+part).entries()){
   assert.ok(!Object.hasOwn(data.lookup,sha256));
   ctx.result=null;
   await ctx.onmessage({data:{mode:1,strict:true,target:data.version,base,change,network:''}});
   const tx=ctx.result;
   assert.equal(tx.status,full.predictions[i][j]);
   assert.equal(tx.change_report.sha256.proposal,sha256);
   const risk=preflight(tx,change);
   results.push(tx.status==='PASS'?'ACCEPTED':tx.status==='FAIL'||risk?.prediction==='REJECTION_RISK'?
    'REJECTED':risk?.prediction==='WARNING_RISK'?'WARNING':
    followup&&await compareNames(base,change,modules,tx)?'SIMILAR_ACCEPTANCE':'ABSTAIN');
  }
  predictions.push(results);
 }
 const rules=hash(readFileSync('public/rc88-preflight.mjs','utf8').replaceAll('\r\n','\n'));
 const comparison=followup?hash(readFileSync('public/rc88-name-comparison.mjs','utf8').replaceAll('\r\n','\n')):null;
 return {engine,rules,...(followup?{comparison}:{}),full,predictions};
}

const followupFile='test/rc88-followup-forecasts.json';
export async function compareVariants(live,followup=false){
 const before=await predictVariants(followup);
 assert.equal(stable(before),readFileSync(followup?followupFile:stored,'utf8').replaceAll('\r\n','\n'));
 const receipt=checkRecorded(live,engine,before.full);
 const outcomes={ACCEPTED:0,REJECTED:0,WARNING:0},conflicts=[];
 let abstentions=0;
 for(const [i,rows] of receipt.reports.entries()){
  for(const [j,[,status]] of rows.entries()){
   const observed=status.endsWith('_REJECTED')?'REJECTED':status.endsWith('_WARNING')?'WARNING':status;
   assert.ok(Object.hasOwn(outcomes,observed));
   outcomes[observed]++;
   const predicted=before.predictions[i][j];
   if(predicted==='ABSTAIN')abstentions++;
   else if((predicted==='SIMILAR_ACCEPTANCE'?'ACCEPTED':predicted)!==observed)conflicts.push({i,j,predicted,observed});
  }
 }
 const diagnostics=[];
 for(const [ordinal,row] of receipt.reports[0].entries()){
  const peer=receipt.reports[1][ordinal];
  if(ordinal===25&&row[2]!==peer[2]){
   const fixture=selectCases(followup?'rc88-full-asm-followup':'rc88-full-asm-variants')[ordinal];
   assert.equal(fixture.index,357);
   assert.ok(fixture.text.includes(' pool /Common/'+(followup?'shopwest':'vx')+'_absent '));
   assert.deepEqual([row[2],peer[2]].sort(),['01020036','01020056']);
   for(const r of [row,peer])assert.deepEqual(r.slice(0,2),[1,'MCPD_REJECTED']);
   diagnostics.push({index:357,asm:row[2],apm:peer[2]});
  }else assert.deepEqual(row,peer);
 }
 return {outcomes,abstentions,conflicts,diagnostics};
}
if(import.meta.main){
 if(process.argv[2]==='--freeze'){
  const r=await predictVariants();
  writeFileSync(stored,stable(r),{flag:'wx'});
  console.log('Frozen prediction digest',hash(stable(r)));
 }else{
  const r=await compareVariants(JSON.parse(readFileSync('test/rc88-variants-live.json')));
  console.log(JSON.stringify(r));
  assert.deepEqual(r.conflicts,[]);
 }
}
