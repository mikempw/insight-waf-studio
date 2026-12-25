// Verify the saved observations against new predictions. This test has
// no management transport and cannot establish live recovery or traffic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const groups=['constraints','state','bindings','aclmerge'];
import {matchRepeat} from '../scripts/rc91-deny-audit.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {predict,comparePart} from '../scripts/rc91-matrix.mjs';

test('component, binding and firewall reruns agree on all 268 original profile checks',async()=>{
 const {results}=await predict(groups,process.env.RC91_COMPARE_NATIVE==='yes');
 const source=readFileSync('test/rc91-ve-components-repeat.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(source).digest('hex'),'dedadd4e6942dc4f9a204cba996b5e041f7a50ea977f19fb71607c9bb1f0c752');
 const observed=JSON.parse(source);
 assert.deepEqual(observed.map(r=>r.part),groups);
 let end=0;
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
 assert.deepEqual(counts,Array(2).fill({ACCEPTED:76,MCPD_REJECTED:48,SYNTAX_REJECTED:8,INPUT_REJECTED:2}));
});
