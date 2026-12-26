// Inspect corrected files first. Only join real VE outcomes after both
// engines have evaluated the client request and its rollback.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {selectCases} from '../test/ve-corpus.mjs';
import {heldPlan} from '../test/rc91-held-repeat.mjs';
import positions from '../test/rc91-held-positions.json' with {type:'json'};
import {verifyMaintenance} from '../test/rc91-maintenance.mjs';
import {monitorInputs} from '../test/rc91-monitor-vectors.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {sslObservations} from './rc91-maintenance-review.mjs';
import {recordedRun} from './rc91-held-results.mjs';
import {pairedValidation} from '../public/readiness.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
export async function correctionPairs(){
 const corrected=await heldPlan('postfixes');
 const monitors=new Map((await monitorInputs()).map(r=>[r.change,r.corrected]));
 const all=positions.flatMap(([part,ids])=>ids.map(index=>[part,index]));
 const previous=recordedRun().repeat.streams;
 assert.equal(previous[0],previous[1]);
 const rows=[];
 for(const [i,[part,index]] of all.entries()){
  const flag=previous[0][i];
  if(flag==='A')continue;
  const {text,sha256}=selectCases('rc88-full-asm-'+part)[index];
  assert.equal(hash(text),sha256);
  let change=monitors.get(text);
  if(flag==='L'){
   assert.equal(change,undefined);
   const group=part==='5'&&index===70?'4':part;
   const j=part==='5'?(index===70?0:index-12):index-19;
   change=selectCases('rc88-full-asm-'+group)[j].text;
   assert.equal(change.replace(' log-settings { /Common/default-log-setting }',''),text);
  }
  assert.notEqual(text,change);
  assert.equal(hash(change),corrected[rows.length]);
  rows.push({part,index,original:sha256,warning:flag==='L'?'APM_LOG_WARNING':'MONITOR_WARNING',
   corrected:hash(change),text,change});
 }
 assert.equal(rows.length,26);
 return rows;
}

export async function exerciseCorrection(inspect,row,modules){
 const {text,change}=row;
 const base=modeledBaseline(modules);
 const listeners=[...change.matchAll(/^ltm virtual (\/Common\/\w+) \{ destination \/Common\/([0-9.]+):(\d+) /gm)];
 assert.equal(listeners.length,1);
 const [,virtual,destination,port]=listeners[0];
 const flow=JSON.stringify({source:'192.0.2.17',destination,port:Number(port),protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop'});
 const replay=(input,undo)=>inspect(base,input,undo,flow);
 const prior=await replay(text);
 assert.equal(prior.rollback_gate.verified,false);
 const candidate=await replay(change);
 assert.equal(candidate.flow.before.outcome,'NO_MATCH');
 assert.equal(candidate.flow.after.virtual,virtual);
 assert.equal(candidate.change_report.impact.untested_virtuals,0);
 const result={modules,status:candidate.status,decision:candidate.change_report.decision,
  path:candidate.flow.status,after:candidate.flow.after.outcome,modeledRollback:false,omissionsBlocked:0,
  findings:[...new Set(candidate.findings.map(f=>f.code))]};
 if(candidate.rollback_gate.verified){
  const script=candidate.generated_rollback.script;
  assert.equal(candidate.flow.after.outcome,'POOL');
  assert.equal(candidate.flow.after.health.health_verified,false);
  assert.equal(candidate.flow.after.health.traffic_verified,false);
  const supplied=await replay(change,script);
  assert.equal(supplied.manual_rollback.matches_baseline,true);
  assert.equal(supplied.rollback_gate.verified,true);
  for(const r of [candidate,supplied]){
   assert.equal(r.flow.rollback.matches_modeled_path,true);
   assert.deepEqual(r.flow.rollback.trace,r.flow.before);
  }
  const lines=script.trimEnd().split('\n');
  assert.ok(lines.length>1);
  for(let i=0;i<lines.length;i++){
   const partial=await replay(change,lines.toSpliced(i,1).join('\n'));
   assert.equal(partial.rollback_gate.verified,false);
   assert.equal(partial.change_report.decision,'BLOCK');
   result.omissionsBlocked++;
  }
  result.modeledRollback=true;
  result.inverse=hash(script);
 }else{
  assert.equal(candidate.change_report.decision,'BLOCK');
 }
 return result;
}

export function fixReceipt(){
 const raw=readFileSync(new URL('../test/rc91-ve-warning-fixes.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'0291ee567156f0101f67e89e8fa18957e28b9820887907e9d86ab7ffcab105e6');
 const {sha256,purpose,started,finished,repeat}=JSON.parse(raw);
 const sample={...sslObservations().base,purpose,started,finished,repeat};
 assert.equal(hash(JSON.stringify(sample)),sha256);
 assert.ok(sample.started>recordedRun().finished);
 return verifyMaintenance(sample,'postfixes');
}

// Do not fold file outcomes into the older transaction-only release totals.
export function checkPairedSummary(original,corrected,now=Date.now()){
 verifyMaintenance(original,'postheld');
 verifyMaintenance(corrected,'postfixes');
 assert.ok(original.finished<corrected.started&&corrected.finished<=now);
 assert.deepEqual(original.maintenance,corrected.maintenance);
 const [first,second]=original.repeat.streams;
 assert.equal(first,second);
 const count=code=>first.split(code).length-1;
 const warnings=count('L')+count('M');
 for(const stream of corrected.repeat.streams)assert.equal(stream,'A'.repeat(warnings));
 const summary={checkedAt:original.finished,correctedAt:corrected.finished,
  devices:original.repeat.streams.length,inputs:first.length,cleanPerDevice:count('A'),
  monitorWarnings:count('M'),loggingWarnings:count('L'),correctionsPerDevice:warnings,
  rollbackVerified:false,deploymentEnabled:false};
 assert.deepEqual(summary,pairedValidation);
 return summary;
}

export function recordedPairedSummary(){
 return checkPairedSummary(recordedRun(),fixReceipt());
}

export async function auditCorrections(native=false){
 const {inspect}=editInspector(native,'merge');
 const rows=[];
 for(const row of await correctionPairs()){
  const {text,change,...info}=row;
  const sides=[];
  for(const modules of profiles)sides.push(await exerciseCorrection(inspect,row,modules));
  rows.push({...info,sides});
 }
 const {repeat,finished}=fixReceipt();
 for(const [i,row] of rows.entries())for(const [j,side] of row.sides.entries()){
  side.mcpd=({A:'ACCEPTED',L:'APM_LOG_WARNING',M:'MONITOR_WARNING'})[repeat.streams[j][i]];
 }
 const all=rows.flatMap(r=>r.sides);
 return {source:'recorded',finished,status:'HOLD',proposals:rows.length,distinct:new Set(rows.map(r=>r.corrected)).size,
  accepted:all.filter(r=>r.mcpd==='ACCEPTED').length,modeledRollback:all.filter(r=>r.modeledRollback).length,
  omissionsBlocked:all.reduce((n,s)=>n+s.omissionsBlocked,0),
  committedRollbackVerified:false,liveTrafficVerified:false,deploymentEnabled:false,rows};
}

if(import.meta.main){
 const result=await auditCorrections(process.argv.includes('--native'));
 if(!process.argv.includes('--details'))delete result.rows;
 console.log(JSON.stringify(result,null,2));
 if(result.accepted!==52)process.exitCode=1;
}
