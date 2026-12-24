// No appliance connections. A list-only subprocess cannot dispatch the tool.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {predictionRequest,predictionReceipt,predictionDiagnostic} from '../scripts/rc88-predict.mjs';
import {expectedPredictions} from './rc88-prediction-trial.mjs';
import {isInspection} from './rc57-authority.mjs';

const engine='a'.repeat(64);
const request=predictionRequest().trimEnd().split('\n');
const init=request.slice(0,3).join('\n')+'\n';
assert.deepEqual(request.slice(0,3).map(s=>JSON.parse(s).method),['initialize','notifications/initialized','tools/list']);
const proc=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/private/synthetic','predictions-rc88@192.0.2.1'],
 {input:init,encoding:'utf8',timeout:10000});
assert.equal(proc.status,0);
const preamble=proc.stdout;
function sample(){
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-predictions',version:'17.5.1.6',build:'0.0.25',
  started:2000,finished:100000,engine,evidence:'b'.repeat(64),
  profiles:[{modules:'asm,ltm',reason:'SOFTWARE_UPDATE_STATUS_ONLY'},{modules:'apm,ltm',reason:'RAW_MATCH'}],
  reports:expectedPredictions(),unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
function frame(value){
 return preamble+JSON.stringify({jsonrpc:'2.0',id:3,result:{
  content:[{type:'text',text:JSON.stringify(value)}],isError:false}})+'\n';
}
const read=output=>predictionReceipt(output,1900,100100,engine);

test('advertised tool has no parameters, and only exact controls and corrections are reported',()=>{
 assert.equal(isInspection('predictions88'),true);
 assert.equal(isInspection('predictions88-write'),false);
 assert.equal(request.length,4);
 assert.deepEqual(JSON.parse(request[3]),{jsonrpc:'2.0',id:3,method:'tools/call',
  params:{name:'bigip_lab_predictions_rc88',arguments:{}}});
 const r=sample(),result=read(frame(r));
 assert.deepEqual(result,{...r,recordedAt:new Date(r.finished).toISOString(),batches:22,accepted:10,rejected:12});
 assert.doesNotMatch(JSON.stringify(result),/private|192\.0\.2\.|\/Common\/|challenge|stateDigest|tmsh/i);
});

test('stale, swapped, drifted, wrong-engine or substituted predictions cannot publish a receipt',()=>{
 for(const alter of [x=>x.reports.pop(),x=>x.reports.reverse(),x=>x.reports[0].rows.reverse(),
  x=>x.reports[0].rows[0].codes[0]='01070712',x=>x.reports[1].rows[0].status='ACCEPTED',
  x=>x.reports[0].rows[1].status='INCONCLUSIVE',x=>x.reports[1].rows[1].sha256=engine,
  x=>x.profiles.reverse(),x=>x.profiles[0].reason='UNKNOWN',x=>x.profiles[0].host='private',
  x=>x.engine='c'.repeat(64),x=>x.evidence='private',x=>x.evidence=x.engine,
  x=>x.version='21.1',x=>x.build='0.0.26',x=>x.quarantines=0,x=>x.status='PASS',
  x=>x.reentryAuthorized=true,x=>x.deploymentEnabled=true,x=>x.rollbackVerified=true,
  x=>x.validationOnly=false,x=>x.exclusiveWriterProven=true,x=>x.serviceRecoveryVerified=true,
  x=>x.historicalRecoveryVerified=true,x=>x.unchanged=false,x=>x.extra='private',
  x=>x.started=1800,x=>x.finished=100101,x=>x.finished=x.started]){
  const row=sample();alter(row);assert.throws(()=>read(frame(row)));
 }
 assert.throws(()=>predictionReceipt(frame(sample()),1900,110000,engine));
 assert.throws(()=>predictionReceipt(frame(sample()),1900,100100,'invalid'));
 const late={...sample(),finished:1802001};
 assert.throws(()=>predictionReceipt(frame(late),1900,late.finished,engine));
});

test('duplicate JSON fields, wrong scope, extra content and noncanonical replies fail closed',()=>{
 const valid=frame(sample());
 for(const output of [valid+valid,valid.trimEnd(),valid.replace('predictions_rc88','reviews_rc88'),
  valid.replace('"id":3','"id":3,"id":3'),valid.replace('"isError":false','"isError":true'),
  valid.replace('"additionalProperties":false','"additionalProperties":true'),
  valid.replace('"id":3','"id":2'),valid.replace('"result":','"error":null,"result":'),
  valid.replace('OBSERVED','OBSERVED\\u0000'),valid.replace('OBSERVED','X'.repeat(32768))]){
  assert.throws(()=>read(output));
 }
});

test('invalid command line never prints a receipt or a caller path',()=>{
 const r=spawnSync(process.execPath,['scripts/rc88-predict.mjs','private'],{encoding:'utf8',timeout:10000});
 assert.equal(r.status,1);
 assert.equal(r.stdout,'');
 assert.doesNotMatch(r.stderr,/private|sqlite|\/tmp\//);
});

test('diagnostics accept only fixed phases and pinned prediction mismatches',()=>{
 const mismatch='APM_LTM_CASE_0_EXPECTED_MCPD_REJECTED_01070333_OBSERVED_ACCEPTED';
 for(const phase of [mismatch,'ASM_LTM_TRANSPORT_OR_CAPTURE','APM_LTM_PAIR_POSTCHECK',
  'PAIR_BASELINE','OFFLINE_MODEL','ENGINE_CHANGED','ASM_LTM_INVALID_REPORT',
  'ASM_LTM_CASE_10_EXPECTED_ACCEPTED_OBSERVED_MCPD_REJECTED_01070712']){
  assert.equal(predictionDiagnostic(phase),phase);
 }
 for(const value of [mismatch+'\nprivate',mismatch.replace('_0_','_11_'),mismatch.replace('01070333','01070712'),
  mismatch.replace('OBSERVED_ACCEPTED','OBSERVED_MCPD_REJECTED_01070333'),
  'private.sqlite','192.0.2.1','x'.repeat(129),'',null,[],undefined]){
  assert.equal(predictionDiagnostic(value),'UNCONFIRMED_MCP_RESPONSE');
 }
});

test('a failed local model uses the separate diagnostic channel and never opens the pair',
 {skip:process.platform!=='linux'},()=>{
 const code=`
  import {predictionTrial} from './test/rc88-prediction-trial.mjs';
  import fs from 'node:fs';
  import {syncBuiltinESMExports} from 'node:module';
  fs.readFileSync=()=>{throw Error('private snapshot 192.0.2.1')};
  syncBuiltinESMExports();
  try{predictionTrial()}catch(error){console.error(error.message);process.exitCode=1}
 `;
 const proc=spawnSync(process.execPath,['--input-type=module','-e',code],{
  stdio:['pipe','pipe','pipe','pipe'],encoding:'utf8',timeout:10000,
  env:{STUDIO_PREDICTION_DIAGNOSTIC:'3'}});
 assert.equal(proc.status,1);
 assert.equal(proc.stdout,'');
 assert.equal(proc.stderr.trim(),'Unconfirmed prediction trial');
 assert.equal(proc.output[3],'OFFLINE_MODEL');
 assert.equal(predictionDiagnostic(proc.output[3]),'OFFLINE_MODEL');
});
