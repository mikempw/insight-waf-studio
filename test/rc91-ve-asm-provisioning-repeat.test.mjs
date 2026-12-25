// Verify the saved observations against new predictions. This test has
// no management transport and cannot establish live recovery or traffic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {checkSharedReceipt} from './rc91-protocol-trial.mjs';
const groups=['methodguard','methodmore'];
import {matchRepeat} from '../scripts/rc91-deny-audit.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {predict,comparePart} from '../scripts/rc91-matrix.mjs';

test('WAF and HTTP method reruns agree on all 192 original profile checks',async()=>{
 const {results}=await predict(groups,process.env.RC91_COMPARE_NATIVE==='yes');
 const source=readFileSync('test/rc91-ve-asm-provisioning-repeat.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(source).digest('hex'),'794de2b10cedc4578646b1df4ef80955ef6d31fb84bd6b422570476256293297');
 const [shared,...observed]=JSON.parse(source);
 const original=checkSharedReceipt(JSON.parse(readFileSync('test/rc91-ve-shared.json','utf8')));
 checkSharedReceipt(shared);
 assert.ok(shared.started>original.finished);
 assert.deepEqual(shared.reports,original.reports);
 assert.deepEqual(shared.reports.map(r=>r.namespaces.find(([n])=>n==='asm-policy')?.[1]),['OK','UNEXPECTED']);
 assert.deepEqual(observed.map(r=>r.part),groups);
 let end=shared.finished;
 const counts=[{},{}];
 for(const [index,r] of observed.entries()){
  const prior=readReceipt(groups[index]);
  assert.ok(r.started>end);
  end=r.finished;
  matchRepeat(prior,r);
  const {unknown,disagreements,strictConflicts}=comparePart(results[index],r);
  assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
  for(const [p,list] of r.reports.entries())for(const [,key] of list)counts[p][key]=(counts[p][key]??0)+1;
  for(const corrupt of [x=>x.rollbackVerified=true,x=>x.profiles.reverse(),
   x=>x.reports[1].pop(),x=>x.unchanged=false,x=>x.inputs=prior.evidence]){
   const altered=structuredClone(r);
   corrupt(altered);
   assert.throws(()=>matchRepeat(prior,altered));
  }
 }
 assert.deepEqual(counts,Array(2).fill({ACCEPTED:68,MCPD_REJECTED:22,SYNTAX_REJECTED:6}));
});
