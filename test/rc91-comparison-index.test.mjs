import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparisonData} from '../scripts/rc91-comparison-index.mjs';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {reviewComparisons} from '../public/verification.mjs';
import {comparisonGuidance,serviceComparison} from '../public/rc91-service-comparison.mjs';

test('the published comparison index reproduces the frozen sources',async()=>{
 const index=readFileSync('public/rc91-comparison-data.mjs','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(index).digest('hex'),'aace5e76acf93c4817f079ecb87610f46376bf80d6d4a0fec71e2922ff0e61ac');
 assert.equal(index,await comparisonData());
});

test('every distinct recorded refusal stays blocked and has a review path or a specific exclusion',async()=>{
 await prepareFull();
 const {inspect,target}=editInspector(false,'merge');
 const seen=new Set(),counts=start.profiles.map(()=>({}));
 for(const {part} of start.results){
  const receipt=readReceipt(part),rows=selectCases('rc88-full-asm-'+part);
  for(const [i,{text,sha256}] of rows.entries()){
   if(seen.has(sha256)||!receipt.reports.every(list=>list[i][0]===1))continue;
   seen.add(sha256);
   for(const [p,profile] of start.profiles.entries()){
    const base=modeledBaseline(profile),tx=await inspect(base,text);
    const e=await recordedMerge(base,text,profile,target,tx);
    assert.equal(tx.status,'FAIL',part+' #'+i);
    await reviewComparisons(base,text,profile,tx,e,()=>null);
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(tx.native_verified,false);
    let kind;
    if(!e?.match){
     assert.ok(part==='accessprobe'||String(part)==='5'&&i===88,part+' #'+i);
     assert.ok(!e?.serviceAlternative&&!e?.comparisonGuidance&&!e?.familyAlternatives);
     assert.equal(await serviceComparison(base,text,profile),null);
     kind=part==='accessprobe'?'independent':'template';
    }else{
     assert.equal(e.blocked,true);
     assert.equal(e.comparison.reason,'RECORDED_REJECTION');
     if(e.comparison.review?.correction)kind='archived';
     else if(e.serviceAlternative)kind=e.serviceAlternative.linked?'linked':'other';
     else if(e.familyAlternatives){
      assert.deepEqual(e.familyAlternatives.map(x=>x.kind),['remove','repair']);
      kind='choice';
     }else{
      assert.ok(e.comparisonGuidance,part+' #'+i);
      assert.equal(await comparisonGuidance(base,text+' ',profile),null);
      assert.equal(await comparisonGuidance(base+' ',text,profile),null);
      kind='guidance';
     }
    }
    counts[p][kind]=(counts[p][kind]??0)+1;
   }
  }
 }
 assert.equal(seen.size,4141);
 assert.deepEqual(counts,Array(2).fill({archived:177,other:3224,linked:691,choice:3,guidance:15,independent:30,template:1}));
});
