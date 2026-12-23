// Strict LTM predictions on synthetic baselines precede every attended
// verify-merge. Corrections are linked by digest, including a shared HTTPS fix.
// The original observations are ASM/LTM only. APM/LTM is a new comparison.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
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

export function modelPredictions(){
 const engine=sha(readFileSync(binary));
 const dir=mkdtempSync('/dev/shm/rc88-predictions-');
 try{
  const forecasts=expectedPredictions().map(({provisioned,rows},i)=>{
   const base=dir+'/base'+i;
   writeFileSync(base,'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n'+
    provisioned.map(m=>'sys provision '+m+' { level nominal }\n').join(''),{flag:'wx',mode:0o600});
   return selectCases(keys[i]).map(({text,sha256},j)=>{
    const path=base+'-case'+j;
    writeFileSync(path,text,{flag:'wx',mode:0o600});
    const run=spawnSync(binary,['merge',base,path,'--strict','--target','17.5.1.6'],
     {encoding:'utf8',timeout:10000,maxBuffer:1048576,env:{}});
    const good=rows[j].status==='ACCEPTED';
    assert.equal(run.status,good?0:1);
    const result=JSON.parse(run.stdout);
    assert.equal(result.strict,true);
    assert.equal(result.forward_status,good?'PASS':'FAIL');
    assert.equal(result.status,result.forward_status);
    assert.equal(result.rollback_gate.verified,good);
    if(good){
     assert.equal(result.generated_rollback.matches_baseline,true);
     assert.ok(result.generated_rollback.command_count>0);
    }
    return {sha256,forward:result.forward_status,offlineInverse:result.rollback_gate.verified};
   });
  });
  assert.equal(sha(readFileSync(binary)),engine);
  return {engine,forecasts};
 }finally{rmSync(dir,{recursive:true,force:true})}
}

export function predictionTrial(host,pins,sockets,anchor,args){
 const model=modelPredictions();
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args);
 const expected=expectedPredictions(),reports=[];
 observe();
 for(const [i,key] of keys.entries()){
  const [transport,binding]=bind(i);
  let result;
  try{result=recheck(transport,key,binding)}
  finally{observe()}
  assert.deepEqual(result,expected[i]);
  reports.push(result);
 }
 assert.equal(sha(readFileSync(binary)),model.engine);
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-predictions',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,
  engine:model.engine,evidence:sha(JSON.stringify(['rc88/predictions',model,samples,reports])),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),
  reports,unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
