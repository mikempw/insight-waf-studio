// No SSH. Exercise exact historical rows, both offline engines and bad frames.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {checkPrediction,predictionDifference,expectedPredictions,modelPredictions} from './rc88-prediction-trial.mjs';
import {parseCorpus,selectCases,recheck} from './ve-corpus.mjs';
import {repairs} from './ltm-repairs.mjs';

const keys=['rc88-predict-asm','rc88-predict-apm'];
const sha=data=>createHash('sha256').update(data).digest('hex');

test('both profiles predict six exact native rejections and five distinct accepted corrections',()=>{
 const expected=expectedPredictions();
 assert.deepEqual(expected.map(r=>r.provisioned),[['asm','ltm'],['apm','ltm']]);
 assert.deepEqual(expected[0].rows,expected[1].rows);
 for(const [i,{rows}] of expected.entries()){
  const inputs=selectCases(keys[i]);
  assert.equal(new Set(rows.map(r=>r.sha256)).size,11);
  const negatives=rows.filter(r=>r.status==='MCPD_REJECTED');
  const fixes=rows.filter(r=>r.status==='ACCEPTED');
  assert.deepEqual(negatives.map(r=>r.codes[0]),['01070333','0107176c','01070734','01071811','01070712','01070712']);
  assert.equal(fixes.length,5);
  assert.deepEqual(new Set(negatives.map(r=>repairs.find(p=>p.original===r.sha256).corrected)),
   new Set(fixes.map(r=>r.sha256)));
  assert.deepEqual(inputs.map(r=>sha(r.text)),rows.map(r=>r.sha256));
  assert.throws(()=>recheck([],keys[i]),/Missing prediction binding/);
  assert.throws(()=>recheck([],keys[i],{modules:expected[1-i].provisioned.join(',')}),/Invalid binding/);
 }
});

test('truncated, swapped, drifted or wrong verdicts cannot match predicted observations',()=>{
 for(const [i,expected] of expectedPredictions().entries()){
  const raw=expected.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' ')).concat('UNCHANGED').join('\n');
  const compare=text=>assert.deepEqual(parseCorpus(text,keys[i]),expected);
  compare(raw);
  for(const input of [raw.split('\n').slice(1).join('\n'),raw.replace('UNCHANGED','CHANGED'),
   raw.replace('01070333','0107176c'),raw.replace('0 ACCEPTED','1 MCPD_REJECTED 01070333'),
   raw.replace('1 MCPD_REJECTED 01070333','0 ACCEPTED'),raw.replace('0 ACCEPTED','0 INCONCLUSIVE'),
   raw.split('\n').reverse().join('\n'),raw.replace(expected.rows[0].sha256,expected.rows[1].sha256)]){
   assert.throws(()=>compare(input));
  }
 }
});

test('strict bundled browser verifier blocks the exact bad inputs and restores each modeled fix',async()=>{
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 for(const [i,{provisioned,rows}] of expectedPredictions().entries()){
  const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n'+
   provisioned.map(m=>'sys provision '+m+' { level nominal }\n').join('');
  for(const [j,{text:change}] of selectCases(keys[i]).entries()){
   worker.result=null;
   await worker.onmessage({data:{mode:1,strict:true,base,change,network:'',target:'17.5.1.6'}});
   const result=worker.result,good=rows[j].status==='ACCEPTED';
   const input=selectCases(keys[i])[j];
   const report=structuredClone(result);
   checkPrediction(report,base,input,rows[j]);
   if(j<=1){
    assert.throws(()=>checkPrediction(report,base+' ',input,rows[j]));
    assert.throws(()=>checkPrediction(report,base,{...input,text:change+' '},rows[j]));
    for(const patch of [r=>r.native_verified=true,r=>r.target_version='21.1',
     r=>r.change_report.sha256.proposal='0'.repeat(64),r=>r.change_report.sha256.network=sha(''),
     r=>r.change_report.sha256.rollback=sha('private'),r=>r.change_report.target='21.1',
     r=>r.generated_rollback.script='private',r=>r.rollback_gate.verified=!good]){
     const altered=structuredClone(report);
     patch(altered);
     assert.throws(()=>checkPrediction(altered,base,input,rows[j]));
    }
   }
   assert.equal(result.native_verified,false);
   assert.equal(result.forward_status,good?'PASS':'FAIL');
   assert.equal(result.status,result.forward_status);
   assert.equal(result.rollback_gate.verified,good);
   if(good)assert.equal(result.generated_rollback.matches_baseline,true);
  }
 }
});

test('native strict predictions run before the live adapter and include engine identity',
 {skip:process.platform!=='linux'||process.arch!=='x64'||!existsSync('offline/bin/linux-x86_64/bigip-offline')},()=>{
 const {engine,forecasts}=modelPredictions();
 assert.equal(engine,sha(readFileSync('offline/bin/linux-x86_64/bigip-offline')));
 assert.deepEqual(forecasts,expectedPredictions().map(r=>r.rows.map(({sha256,status})=>({
  sha256,forward:status==='ACCEPTED'?'PASS':'FAIL',offlineInverse:status==='ACCEPTED'
 }))));
});

test('native disagreements identify the first differing case without returning any raw details',()=>{
 const expected=expectedPredictions()[0],actual=structuredClone(expected);
 assert.equal(predictionDifference(actual,expected),null);
 Object.assign(actual.rows[0],{status:'ACCEPTED',exit:0,codes:[]});
 assert.equal(predictionDifference(actual,expected),'CASE_0_EXPECTED_MCPD_REJECTED_01070333_OBSERVED_ACCEPTED');
 Object.assign(actual.rows[0],{status:'MCPD_REJECTED',exit:1,codes:['01020036']});
 assert.equal(predictionDifference(actual,expected),'CASE_0_EXPECTED_MCPD_REJECTED_01070333_OBSERVED_MCPD_REJECTED_01020036');
 actual.rows[0].codes=['192.0.2.81'];
 assert.equal(predictionDifference(actual,expected),'CASE_0_EXPECTED_MCPD_REJECTED_01070333_OBSERVED_UNCONFIRMED');
 actual.rows.reverse();
 assert.equal(predictionDifference(actual,expected),'INVALID_REPORT');
});
