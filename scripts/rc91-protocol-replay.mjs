// Compare the forecast on exact complete commands with the paired,
// validate-only TMSH receipt. No appliance calls or device input.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {protocolVectors,checkProtocolReceipt} from '../test/rc91-protocol-trial.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
export async function protocolPlan(native=false){
 const js=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.output=r};
 runInNewContext(js,ctx);
 const forecasts=[];
 const base=labBase,target='17.5.1.6';
 for(const {id,commands} of protocolVectors()){
  const change=commands.join('\n');
  ctx.output=null;
  await ctx.onmessage({data:{mode:7,base,change,strict:true,target,network:''}});
  const tx=structuredClone(ctx.output);
  assert.equal(tx.native_verified,false);
  assert.equal(tx.change_report.sha256.proposal,hash(change));
  assert.equal(tx.change_report.sha256.baseline,hash(base));
  if(native){
   const proc=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{
    input:JSON.stringify({operation:'verify',mode:'transaction',strict:true,target,base,change}),timeout:10000});
   assert.equal(proc.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(JSON.parse(proc.stdout),tx);
  }
  const forecast=await tmshForecast(tx,base,change);
  forecasts.push({id,proposal:hash(change),status:tx.status,forecast,decision:tx.change_report.decision,findings:tx.findings.map(f=>f.code)});
 }
 return {worker:hash(js),baseline:hash(base),forecasts};
}

export function evaluate(plan,observation){
 const record=checkProtocolReceipt(observation);
 const checks=[],unresolved=[];
 const vectors=protocolVectors();
 assert.equal(plan.forecasts.length,vectors.length);
 assert.equal(plan.baseline,hash(labBase));
 for(const [i,rows] of record.reports.entries())for(const [j,[id,outcome,code]] of rows.entries()){
  const row=plan.forecasts[j];
  assert.equal(id,row.id);
  assert.equal(row.proposal,hash(vectors[j].commands.join('\n')));
  const expected=outcome==='ACCEPTED'?'ACCEPTANCE_POSSIBLE':outcome==='MCPD_REJECTED'?'REJECTION_RISK':null;
  const item={profile:record.profiles[i],id,outcome,code,status:row.status,forecast:row.forecast};
  checks.push(item);
  if(!expected||expected!==row.forecast||(expected==='REJECTION_RISK'&&row.status==='PASS'))unresolved.push(item);
 }
 return {checked:checks.length,accepted:checks.filter(x=>x.outcome==='ACCEPTED').length,
  rejected:checks.filter(x=>x.outcome==='MCPD_REJECTED').length,unresolved};
}

if(import.meta.main){
 const current=await protocolPlan(true);
 if(process.argv[2]==='--plan')writeFileSync('test/rc91-protocol-plan.json',JSON.stringify(current,null,2)+'\n',{flag:'wx'});
 else{
  const live=JSON.parse(readFileSync('test/rc91-ve-protocol.json'));
  const report=evaluate(current,live);
  console.log(JSON.stringify(report,null,2));
  if(report.unresolved.length)process.exitCode=1;
 }
}
