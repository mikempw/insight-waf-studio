// Generate predictions from raw declarations and modeled baselines. No verdict
// lookup in the predictor. Only the comparator reads appliance results.
import assert from 'node:assert/strict';
import {readReceipt,refusalCodes,checkAccepted,inverseProof} from './rc91-review-baseline.mjs';
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {join} from 'node:path';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindPrediction} from '../public/rc88-native.mjs';
import {workerBytes} from '../test/rc88-cross-trial.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const profiles=['asm,ltm','apm,ltm'];

export const parts=[0,1,2,3,4,5,6,'variants','followup'];
function browser(src){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(src,ctx);
 return async data=>{ctx.result=null;await ctx.onmessage({data});return ctx.result};
}
export async function forecasts(native=false,current=false){
 const source=current?'public':'test/recorded-rc88';
 const worker=readFileSync(source+'/rc88-native-worker.js','utf8').replaceAll('\r\n','\n');
 const strictWorker=current?readFileSync('public/offline-worker.js','utf8'):workerBytes();
 await prepareFull();
 const path=join(process.env.CARGO_TARGET_DIR??'offline/validation/target','release/studio-validation');
 const predict=browser(worker),verify=browser(strictWorker);
 const results=[];
 for(const part of parts){
  const cases=selectCases('rc88-full-asm-'+part);
  const rows=[];
  for(const modules of profiles){
   const base=modeledBaseline(modules);
   const inputs=cases.map(({text:change})=>({target:'17.5.1.6',base,change}));
   let cli;
   if(native){
    const r=spawnSync(path,[],{input:inputs.map(x=>JSON.stringify(x)).join('\n')+'\n',encoding:'utf8',maxBuffer:8*1024*1024});
    assert.equal(r.status,0);
    cli=r.stdout.trimEnd().split('\n').map(x=>JSON.parse(x));
    assert.equal(cli.length,inputs.length);
   }
   const values=[];
   for(const [j,input] of inputs.entries()){
    const result=await predict(input),tx=await verify({...input,strict:true,mode:1,network:''});
    if(native)assert.deepEqual(structuredClone(result),cli[j]);
    assert.equal(result.proposal,cases[j].sha256);
    assert.equal(result.baseline,hash(base));
    assert.equal(result.strict,tx.status);
    if(tx.status==='REVIEW')assert.ok(bindPrediction(tx,result));
    const side=profiles.indexOf(modules);
    if(current&&onAcceptedProfile(part,j,side)){
     checkAccepted(part,j,side,tx);
     if(part===5&&(j===149||j===151)){
      assert.equal(side,1);
      assert.equal(tx.change_report.decision,'BLOCK');
      assert.deepEqual(Array.from(tx.change_report.factors,f=>[f.code,f.points]),[[j===149?'URL_CATEGORY_UNTESTED':'URL_FILTER_UNTESTED',80]]);
     }else if(part===5)assert.equal(tx.change_report.decision,'READY_FOR_REVIEW');
     else{
      assert.equal(tx.change_report.decision,'BLOCK');
      const factor=tx.change_report.factors[0];
      assert.equal(factor.points,80);
      if(inverseProof(part,j)[2]===1){
       assert.equal(side,0);
       assert.equal(factor.code,part===3&&j===181?'ASM_DISABLED':'ASM_ASSOCIATION');
      }else assert.ok(['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE'].includes(factor.code));
     }
     assert.notEqual(tx.applied,true);
    }
    // The original DoS declaration was accepted. Its combined creation
    // and deletion was refused on ASM, despite a clean modeled inverse.
    if(current&&part===5&&j===145){
     assert.equal(tx.change_report.decision,'BLOCK');
     assert.equal(tx.rollback_gate.verified,side===0);
     if(side===0){
      assert.equal(tx.status,'PASS');
      assert.equal(tx.generated_rollback.matches_baseline,true);
      assert.equal(tx.generated_rollback.script,'delete security dos profile /Common/qa_dos\n');
      assert.deepEqual(Array.from(tx.change_report.factors,f=>[f.code,f.points]),[['DOS_COMBINED_DELETE',80]]);
     }else{
      assert.equal(tx.status,'REVIEW');
      assert.equal(tx.generated_rollback.script,undefined);
     }
    }
    assert.ok(!result.eligible&&!result.deploymentEnabled&&!result.nativeVerified);
    values.push([result.strict,result.result.prediction,result.result.code]);
   }
   rows.push(values);
  }
  results.push({part,inputs:hash(JSON.stringify(cases.map(c=>c.sha256))),rows});
 }
 return {worker:hash(worker),results};
}
// A pinned inverse can establish structural acceptance. Traffic holds
// and the original profile-specific observations remain independent.
function onAcceptedProfile(part,index,side){
 return Boolean(inverseProof(part,index)?.[2]&(1<<side));
}
// Reviewed dependencies and the earlier transport and limit controls
// now fail strict verification. Their original forward risk must be preserved.
function promotion(part, index){
 if(part===1&&index===72)return 'WIDEIP_POOL_REFERENCE';
 if(part===4&&[28,36].includes(index))return 'UNRESOLVED';
 if(part===5)return {91:'WIDEIP_POOL_REFERENCE',115:'UNRESOLVED',119:'UNRESOLVED',121:'UNRESOLVED',
  124:'DEVICE_GROUP_MEMBER',130:'AVR_OFFBOX_TARGET',134:'AFM_SOURCE_LIST',150:'URL_CATEGORY_DISPLAY_NAME'}[index];
 if(['variants','followup'].includes(part)&&[73,94].includes(index))
  return index===73?'UNRESOLVED':'AFM_SOURCE_LIST';
 if(part===4&&[31,35].includes(index))return 'HTTP2_TLS_COMPATIBILITY';
 if(part===3&&[4,6].includes(index))return 'MEMBER_FIELDS';
 if(part===4&&[11,12].includes(index))return 'WEIGHTED_MEMBER_LIMIT';
 if(part===4&&[20,21].includes(index))return 'WEIGHTED_NODE_LIMIT';
 if(['variants','followup'].includes(part)&&[52,70,71].includes(index))
  return {52:'MEMBER_FIELDS',70:'WEIGHTED_MEMBER_LIMIT',71:'WEIGHTED_NODE_LIMIT'}[index];
 const positions=part===2?[136,178,183,184]:['variants','followup'].includes(part)?[36,45,47,48]:[];
 return ['ADDRESS_CONFLICT','COOKIE_HTTP','HTTP2_TLS_COMPATIBILITY','FASTL4_CONFLICT'][positions.indexOf(index)];
}
export function checkActiveForecast(active,frozen){
 const expected=structuredClone(frozen.results);
 let count=0;
 for(const {part,rows} of expected)for(const row of rows)for(const [i,value] of row.entries()){
  const code=promotion(part,i);
  if(!code)continue;
  assert.deepEqual(value,['REVIEW','REJECTION_RISK',code]);
  row[i]=['FAIL','REJECTION_RISK','STRICT_FAILURE'];
  count++;
 }
 assert.equal(count,82);
 // Pin the additional paired refusals separately from older adjustments.
 // Each position includes both profiles and the original risk explanation.
 const changed=[],additional=[],accepted=[],asm=[],category=[],filter=[];
 for(const [group,{part,inputs,rows}] of expected.entries()){
  const receipt=readReceipt(part);
  assert.equal(receipt.inputs,inputs);
  for(let i=0;i<rows[0].length;i++)for(const [side,row] of rows.entries()){
   if(onAcceptedProfile(part,i,side)){
    assert.deepEqual(row[i].slice(0,2),['REVIEW','ACCEPTANCE_POSSIBLE']);
    if(inverseProof(part,i)[2]===1){
     assert.equal(side,0);
     assert.deepEqual(rows[1][i],row[i]);
     asm.push([part,i,side,row[i][2]]);
    }else if(part===5&&i===149)category.push([part,i,side,row[i][2]]);
    else if(part===5&&i===151)filter.push([part,i,side,row[i][2]]);
    else accepted.push([part,i,side,row[i][2]]);
    for(const peer of receipt.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
    row[i]=['PASS','MODELED_PASS','STRICT_PASS'];
    continue;
   }
   if(row[i][0]===active.results[group].rows[side][i][0])continue;
   assert.deepEqual(row[i].slice(0,2),['REVIEW','REJECTION_RISK']);
   for(const peer of receipt.reports){
    assert.equal(peer[i][0],1);
    assert.ok(['SYNTAX_REJECTED','MCPD_REJECTED','INPUT_REJECTED'].includes(peer[i][1]));
   }
   const next=refusalCodes[part]?.[i];
   if(next){
    assert.equal(row[i][2],next[1]);
    additional.push([part,i,side]);
   }else changed.push([part,i,side,...row[i]]);
   row[i]=['FAIL','REJECTION_RISK','STRICT_FAILURE'];
  }
 }
 // The APM peer retains its strict review even when both merges were accepted.
 assert.equal(asm.length,22);
 assert.equal(hash(JSON.stringify(asm)),'6aa21a28655fcc6115725f1cd5ab6e0dadbe79302c705e1a78ab72fae3fb3cf9');
 // Keep the original 77-entry pin independent of both APM inverses.
 assert.deepEqual(category,[[5,149,1,'PROVISIONING_CONTEXT']]);
 assert.deepEqual(filter,[[5,151,1,'PROVISIONING_CONTEXT']]);
 assert.equal(accepted.length,77);
 assert.deepEqual(accepted.filter(([part])=>part===5).map(row=>row.slice(0,3)),[[5,123,1],[5,125,1],[5,126,1]]);
 assert.equal(hash(JSON.stringify(accepted)),'c19ffa8b1eedb15da0f2ec7f3a3d1cc116a92eb86476273455fe2b755254f4c2');
 assert.equal(additional.length,100);
 assert.equal(changed.length,398);
 assert.equal(hash(JSON.stringify(changed)),'e4e02c09d2e1f262b661e2bd75ca456f1bb376d3dc26f23d30b129251e9cbd07');
 assert.deepEqual(active.results,expected);
}
export function compare(predictions,live=false){
 const tally={},differences=[],unknown=[];
 for(const {part,inputs,rows} of predictions.results){
  const receipt=readReceipt(part);
  const file=live?'native-live-'+part:typeof part==='number'?'repeat-live-'+part:part+'-live';
  const r=JSON.parse(readFileSync('test/rc88-'+file+'.json'));
  assert.equal(r.inputs,inputs);
  assert.equal(r.part,part);
  assert.equal(r.unchanged,true);
  assert.equal(r.status,'HOLD');
  assert.equal(r.validationOnly,true);
  assert.equal(r.deploymentEnabled,false);
  assert.deepEqual(r.profiles.map(x=>x.modules),profiles);
  for(const [i,group] of rows.entries()){
   assert.equal(group.length,r.reports[i].length);
   for(const [j,[strict,prediction,code]] of group.entries()){
    if(strict==='FAIL'&&r.predictions[i][j]==='REVIEW'){
     const code=promotion(part,j);
     if(!code){
      const peer=receipt.reports[i][j];
      assert.equal(inputs,receipt.inputs);
      assert.equal(peer[0],1);
      assert.equal(prediction,'REJECTION_RISK');
      assert.equal(group[j][2],'STRICT_FAILURE');
      assert.deepEqual(r.reports[i][j].slice(0,2),peer.slice(0,2));
      if(peer[2]!==r.reports[i][j][2])
       assert.deepEqual([peer[2],r.reports[i][j][2]].sort(),['01020036','01020056']);
     }else if(['MEMBER_FIELDS','WEIGHTED_MEMBER_LIMIT','WEIGHTED_NODE_LIMIT'].includes(code))
      assert.deepEqual(r.reports[i][j],[1,'INPUT_REJECTED']);
     else{
      const diagnostic={ADDRESS_CONFLICT:'0107003b',COOKIE_HTTP:'01070096',
       HTTP2_TLS_COMPATIBILITY:'01070734',FASTL4_CONFLICT:'01070734',
       AFM_SOURCE_LIST:'01020036',DEVICE_GROUP_MEMBER:'01020036',URL_CATEGORY_DISPLAY_NAME:'01070734',
       WIDEIP_POOL_REFERENCE:'01070233',AVR_OFFBOX_TARGET:'01071af9',
       UNRESOLVED:part===5&&j===115?'01020056':part===5&&j===121?'01070341':'01020036'}[code];
      assert.ok(diagnostic);
      assert.deepEqual(r.reports[i][j],[1,'MCPD_REJECTED',diagnostic]);
     }
    }else if(strict==='PASS'&&r.predictions[i][j]==='REVIEW'){
     assert.ok(onAcceptedProfile(part,j,i));
     assert.deepEqual([prediction,code],['MODELED_PASS','STRICT_PASS']);
     for(const evidence of [r,receipt]){
      assert.equal(evidence.inputs,inputs);
      for(const peer of evidence.reports)assert.deepEqual(peer[j],[0,'ACCEPTED']);
     }
    }else assert.equal(strict,r.predictions[i][j]);
    const status=r.reports[i][j][1];
    const expected=status==='ACCEPTED'?['MODELED_PASS','ACCEPTANCE_POSSIBLE']:status.endsWith('_WARNING')?['WARNING_RISK']:
     status.endsWith('_REJECTED')?['REJECTION_RISK']:[];
    const label=(typeof part==='number'?'archive':part)+'/'+strict+'/'+prediction;
    tally[label]=(tally[label]??0)+1;
    if(prediction==='UNKNOWN')unknown.push([part,i,j,status]);
    else if(!expected.includes(prediction))differences.push([part,i,j,status,prediction,code]);
   }
  }
 }
 return {tally,differences,unknown};
}
if(import.meta.main){
 const current=process.argv.includes('--current');
 assert.ok(!current||!process.argv.includes('--freeze'));
 const forecast=await forecasts(true,current);
 const file='test/rc88-native-forecast.json',text=JSON.stringify(forecast)+'\n';
 if(process.argv.includes('--freeze'))writeFileSync(file,text,{flag:'wx'});
 else if(current){
  const frozen=JSON.parse(readFileSync(file));
  assert.notEqual(forecast.worker,frozen.worker);
  checkActiveForecast(forecast,frozen);
 }else if(!process.argv.includes('--inspect'))assert.ok(readFileSync(file,'utf8').trimEnd()===text.trimEnd());
 const r=compare(forecast,process.argv.includes('--live'));
 console.log(r.tally,r.differences.length,r.unknown.length,r.differences.slice(0,6),r.unknown.slice(0,15));
 assert.equal(r.differences.length,0);
 assert.equal(r.unknown.length,0);
}
