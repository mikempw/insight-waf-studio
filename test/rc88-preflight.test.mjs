import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {preflight} from '../public/rc88-preflight.mjs';
import {modeledBaseline,generateMerge} from '../public/merge-generator.mjs';
import {selectCases,prepareFull} from './ve-corpus.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {readFileSync} from 'node:fs';

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(workerBytes(),ctx);
async function check(change,modules){
 ctx.result=null;
 await ctx.onmessage({data:{mode:1,strict:true,target:'17.5.1.6',base:modeledBaseline(modules),change,network:''}});
 assert.ok(ctx.result?.status);
 const hint=preflight(ctx.result,change);
 if(hint){
  assert.equal(hint.source,'MODEL_ONLY');
  assert.equal(hint.blocked,true);
  for(const flag of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified'])assert.equal(hint[flag],false);
 }
 return hint?.prediction;
}

test('compare issue-based predictions against both profiles without passing the observed verdict into preflight',async()=>{
 await prepareFull();
 let held=0,risks=0,warnings=0,checks=0;
 for(let part=0;part<7;part++){
  const {profiles,reports,predictions}=JSON.parse(readFileSync(new URL('./rc88-full-live-'+part+'.json',import.meta.url)));
  for(const [i,{modules}] of profiles.entries()){
   for(const [j,{text,index}] of selectCases('rc88-full-asm-'+part).entries()){
    const hint=await check(text,modules);
    const actual=reports[i][j][1];
    checks++;
    if(predictions[i][j]!=='REVIEW'){
     assert.equal(hint,undefined);
     continue;
    }
    if(actual.endsWith('_REJECTED')){
     assert.equal(hint,'REJECTION_RISK',String(index));
     risks++;
    }else if(actual.endsWith('_WARNING')){
     assert.equal(hint,'WARNING_RISK',String(index));
     warnings++;
    }else{
     assert.equal(hint,undefined,String(index));
     held++;
    }
   }
  }
 }
 assert.deepEqual({checks,risks,warnings,held},{checks:2706,risks:364,warnings:12,held:511});
});

test('unseen lab names still produce missing-parent warnings and never inherit acceptance',async()=>{
 for(const modules of ['asm,ltm','apm,ltm']){
  for(const prefix of ['warehouse44','shop_eu','west-zone']){
   assert.equal(await check(generateMerge({kind:'missing',prefix}),modules),'REJECTION_RISK');
   assert.equal(await check(generateMerge({kind:'dns',prefix}),modules),undefined);
  }
 }
});
