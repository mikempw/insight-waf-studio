// Strict LTM predictions on synthetic baselines precede every attended
// verify-merge. Corrections are linked by digest, including a shared HTTPS fix.
// The original observations are ASM/LTM only. APM/LTM is a new comparison.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fstatSync,writeSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {fileURLToPath} from 'node:url';
import {pairObserver} from './rc88-trial.mjs';
import {parseCorpus,recheck,selectCases} from './ve-corpus.mjs';
import {repairs} from './ltm-repairs.mjs';
import originals from './ltm-verdicts.json' with {type:'json'};
import accepted from './ltm-corrected.json' with {type:'json'};

const keys=['rc88-predict-asm','rc88-predict-apm'];
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const binary=fileURLToPath(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
const codes=['01070333','0107176c','01070734','01071811','01070712','01070712'];

export function expectedPredictions(){
 for(const capture of [originals,accepted]){
  assert.deepEqual(capture.provisioned,['asm','ltm']);
  assert.ok(capture.unchanged===true&&capture.mode==='verify-merge'&&capture.result==='OBSERVED'&&
   capture.version==='17.5.1.6'&&capture.build==='0.0.25'&&capture.proposalVerified===false);
 }
 return keys.map(key=>{
  const cases=selectCases(key);
  const fixes=new Set(cases.filter(c=>c.module.startsWith('repair/')).map(c=>c.sha256));
  const required=new Set();
  let negative=0;
  const transcript=cases.map(({module,index,text,sha256})=>{
   assert.equal(sha(text),sha256);
   assert.ok(!/['\r\0]|@EPHEMERAL@/.test(text)&&text.trimEnd().split('\n').every(line=>line.startsWith('ltm ')));
   const good=fixes.has(sha256);
   const record=(good?accepted:originals).rows.find(r=>r.sha256===sha256&&r.module===module);
   const expected=good?{exit:0,status:'ACCEPTED',codes:[]}:
    {exit:1,status:'MCPD_REJECTED',codes:[codes[negative++]]};
   assert.deepEqual(record,{module,index,sha256,...expected});
   if(!good){
    const repair=repairs.find(r=>r.id===module&&r.original===sha256);
    assert.ok(repair&&fixes.has(repair.corrected));
    required.add(repair.corrected);
   }
   return [sha256,record.exit,record.status,...record.codes].join(' ');
  });
  assert.equal(negative,codes.length);
  assert.deepEqual(fixes,required);
  return parseCorpus(transcript.concat('UNCHANGED').join('\n'),key);
 });
}

export function checkPrediction(result,baseline,input,row){
 const good=row.status==='ACCEPTED',status=good?'PASS':'FAIL';
 const {change_report:report,generated_rollback:inverse,rollback_gate:gate}=result;
 assert.equal(input.sha256,row.sha256);
 assert.equal(sha(input.text),row.sha256);
 assert.ok(result.strict===true&&result.native_verified===false&&result.mode==='merge'&&
  result.target_version==='17.5.1.6'&&result.status===status&&result.forward_status===status);
 assert.ok(report.schema==='bigip-offline/change-review-v1'&&report.target===result.target_version&&
  report.mode==='merge'&&report.strict===true&&report.status===status&&report.forward_status===status);
 assert.deepEqual(report.sha256,{baseline:sha(baseline),proposal:row.sha256,network:null,
  rollback:good?sha(inverse.script):null});
 assert.deepEqual(gate,{required:true,source:'generated',verified:good,status:good?'VERIFIED':'BLOCKED'});
 assert.deepEqual(report.rollback.gate,gate);
 assert.ok(report.rollback.manual==='NOT_REQUESTED'&&report.rollback.generated===inverse.status);
 if(good){
  assert.ok(inverse.status==='PASS'&&inverse.matches_baseline===true&&inverse.native_verified===false&&
   typeof inverse.script==='string'&&inverse.script.trim()&&inverse.command_count>0&&
   inverse.command_count===inverse.script.trimEnd().split('\n').length);
 }else{
  assert.ok(inverse.status==='NOT_RUN'&&!inverse.script&&inverse.matches_baseline!==true&&report.decision==='BLOCK');
 }
 return {sha256:row.sha256,forward:status,offlineInverse:good};
}

export function modelPredictions(){
 const engine=sha(readFileSync(binary));
 const dir=mkdtempSync('/dev/shm/rc88-predictions-');
 try{
  const forecasts=expectedPredictions().map(({provisioned,rows},i)=>{
   const base=dir+'/base'+i;
   const baseline='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n'+
    provisioned.map(m=>'sys provision '+m+' { level nominal }\n').join('');
   writeFileSync(base,baseline,{flag:'wx',mode:0o600});
   return selectCases(keys[i]).map((input,j)=>{
    const path=base+'-case'+j;
    writeFileSync(path,input.text,{flag:'wx',mode:0o600});
    const run=spawnSync(binary,['merge',base,path,'--strict','--target','17.5.1.6'],
     {encoding:'utf8',timeout:10000,maxBuffer:1048576,env:{}});
    const good=rows[j].status==='ACCEPTED';
    assert.equal(run.status,good?0:1);
    return checkPrediction(JSON.parse(run.stdout),baseline,input,rows[j]);
   });
  });
  assert.equal(sha(readFileSync(binary)),engine);
  return {engine,forecasts};
 }finally{rmSync(dir,{recursive:true,force:true})}
}

// The supervisor owns a dedicated diagnostic pipe. Never forward SSH stderr,
// exception messages, captured declarations, or values outside the allowlist.
const outcome=row=>{
 if(row.status==='MCPD_REJECTED'&&row.exit===1&&row.codes.length===1&&/^[a-f0-9]{8}$/.test(row.codes[0]))
  return 'MCPD_REJECTED_'+row.codes[0];
 if(['ACCEPTED','INPUT_REJECTED','SYNTAX_REJECTED','MONITOR_WARNING','INCONCLUSIVE'].includes(row.status))
  return row.status;
 return 'UNCONFIRMED';
};
export function predictionDifference(actual,expected){
 if(isDeepStrictEqual(actual,expected))return null;
 if(!Array.isArray(actual?.rows)||actual.rows.length!==expected.rows.length||
  !isDeepStrictEqual({...actual,rows:expected.rows},expected))return 'INVALID_REPORT';
 for(const [i,row] of expected.rows.entries()){
  const other=actual.rows[i];
  if(isDeepStrictEqual(row,other))continue;
  if(other?.sha256!==row.sha256||other?.module!==row.module||other?.index!==row.index||
   !Array.isArray(other.codes))return 'INVALID_REPORT';
  return 'CASE_'+i+'_EXPECTED_'+outcome(row)+'_OBSERVED_'+outcome(other);
 }
 return 'INVALID_REPORT';
}

export function predictionTrial(host,pins,sockets,anchor,args){
 let phase='OFFLINE_MODEL';
 try{
  return compare(host,pins,sockets,anchor,args,value=>{phase=value});
 }catch{
  try{
   if(process.env.STUDIO_PREDICTION_DIAGNOSTIC==='3'&&fstatSync(3).isSocket())writeSync(3,phase);
  }catch{}
  throw Error('Unconfirmed prediction trial');
 }
}
function compare(host,pins,sockets,anchor,args,setPhase){
 const model=modelPredictions();
 setPhase('PAIR_BASELINE');
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args);
 const expected=expectedPredictions(),reports=[];
 observe();
 for(const [i,key] of keys.entries()){
  const prefix=i===0?'ASM_LTM_':'APM_LTM_';
  setPhase(prefix+'TRANSPORT_OR_CAPTURE');
  const [transport,binding]=bind(i);
  let result;
  try{result=recheck(transport,key,binding)}
  finally{
   setPhase(prefix+'PAIR_POSTCHECK');
   observe();
   setPhase(prefix+'TRANSPORT_OR_CAPTURE');
  }
  setPhase(prefix+'INVALID_REPORT');
  const difference=predictionDifference(result,expected[i]);
  if(difference){
   setPhase(prefix+difference);
   throw Error('Comparison failed');
  }
  reports.push(result);
 }
 setPhase('ENGINE_CHANGED');
 assert.equal(sha(readFileSync(binary)),model.engine);
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-predictions',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,
  engine:model.engine,evidence:sha(JSON.stringify(['rc88/predictions',model,samples,reports])),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),
  reports,unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
