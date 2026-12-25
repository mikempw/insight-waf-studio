// Reconcile every accepted REVIEW on the original profiles with the UI.
// Keep the independent access prediction sample outside the editor lookup.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {selectCases,prepareFull} from './ve-corpus.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
test('all frozen accepted editor reviews explain the hold without granting deployment',{timeout:300000},async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const inspect=async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
 await prepareFull();
 const seen=new Set(),held=new Set(),alternatives=new Set(),counts={};
 const version='17.5.1.6',build='0.0.25';
 let independent=0;
 for(const {part} of start.results){
  const receipt=readReceipt(part);
  for(const [i,{sha256,text:change}] of selectCases('rc88-full-asm-'+part).entries()){
   if(seen.has(sha256))continue;
   seen.add(sha256);
   if(receipt.reports[0][i][1]!=='ACCEPTED')continue;
   for(const peer of receipt.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
   for(const modules of start.profiles){
    const base=modeledBaseline(modules);
    const ref=matrixLookup({version,build,modules,baselineSha256:hash(base),proposalSha256:sha256});
    if(part==='accessprobe'){
     assert.equal(ref,null);
     independent++;
     continue;
    }
    assert.equal(ref?.native,'ACCEPTED');
    if(ref.strict==='PASS')continue;
    assert.equal(ref.strict,'REVIEW');
    const proof=await acceptedReview({base,change,modules,version,build,keepSettingProfile:true},inspect);
    assert.ok(proof?.message,part+' #'+i+' '+modules);
    for(const result of [proof,proof.alternative].filter(Boolean)){
     assert.ok(result.blocked&&!result.eligible&&!result.deploymentEnabled&&!result.nativeVerified&&!result.rollbackVerified);
    }
    held.add(sha256);
    counts[proof.kind]=(counts[proof.kind]??0)+1;
    const alt=proof.alternative;
    if(!alt)continue;
    assert.ok(alt.strict&&alt.negativeControlRejected&&alt.undo);
    assert.ok(alt.base!==base||alt.change!==change);
    assert.equal(alt.baselineSha256,hash(alt.base));
    assert.equal(alt.proposalSha256,hash(alt.change));
    alternatives.add(sha256);
   }
  }
 }
 assert.deepEqual([seen.size,independent,held.size,alternatives.size],[8880,54,2209,1081]);
 assert.deepEqual(counts,{OTHER_PROFILE:1890,CREDENTIAL_REQUIRED:2,SERVICE_CORRECTION:130,
  CURRENT_SETTING:6,FIRST_USE_BLOCKED:308,STRUCTURAL_ONLY:1941,MISSING_PRIOR:6});
});
