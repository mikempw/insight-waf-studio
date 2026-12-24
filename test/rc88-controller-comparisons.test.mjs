import test from 'node:test';
import assert from 'node:assert/strict';
import results from './rc88-controller-comparisons.json' with {type:'json'};
import prior from './rc88-baseline-live.json' with {type:'json'};
import last from './rc88-rollback-recheck.json' with {type:'json'};

test('attended paired observations retain the historical difference and both holds',()=>{
 assert.equal(results.length,2);
 let previous=last.settings.finished;
 const seen=new Set([prior.evidence]);
 for(const r of results){
  assert.deepEqual(r,{...prior,started:r.started,finished:r.finished,evidence:r.evidence});
  assert.ok(r.started>previous&&r.finished>r.started);
  assert.match(r.evidence,/^[a-f0-9]{64}$/);
  assert.ok(!seen.has(r.evidence));
  assert.equal(r.historicalBaselineMatched,false);
  assert.equal(r.rollbackVerified,false);
  assert.equal(r.exclusiveWriterProven,false);
  assert.equal(r.quarantines,2);
  seen.add(r.evidence);
  previous=r.finished;
 }
});
