// Verify the saved observations against new predictions. This test has
// no management transport and cannot establish live recovery or traffic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {groups} from '../scripts/rc91-translation-audit.mjs';
import {matchRepeat} from '../scripts/rc91-deny-audit.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {predict,comparePart} from '../scripts/rc91-matrix.mjs';

test('paired SNAT and persistence reruns agree on all 720 original profile checks',async()=>{
 const {results}=await predict(groups,process.env.RC91_COMPARE_NATIVE==='yes');
 const source=readFileSync('test/rc91-ve-access-hazards.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(source).digest('hex'),'99b4d6c149d75b9c437fcdf9d65d67513fc29ad99d92c26b259ba115d11d9d87');
 const observed=JSON.parse(source);
 assert.deepEqual(observed.map(r=>r.part),groups);
 let end=0;
 const counts={ACCEPTED:0,MCPD_REJECTED:0};
 for(const [index,r] of observed.entries()){
  const prior=readReceipt(groups[index]);
  assert.ok(r.started>end);
  end=r.finished;
  matchRepeat(prior,r);
  const {unknown,disagreements,strictConflicts}=comparePart(results[index],r);
  assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
  assert.deepEqual(r.reports[0],r.reports[1]);
  for(const [,key] of r.reports[0])counts[key]++;
  for(const corrupt of [x=>x.rollbackVerified=true,x=>x.profiles.reverse(),
   x=>x.reports[1].pop(),x=>x.unchanged=false,x=>x.inputs=prior.evidence]){
   const altered=structuredClone(r);
   corrupt(altered);
   assert.throws(()=>matchRepeat(prior,altered));
  }
 }
 assert.deepEqual(counts,{ACCEPTED:214,MCPD_REJECTED:146});
});
