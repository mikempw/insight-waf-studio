import test from 'node:test';
import assert from 'node:assert/strict';
import {expectedReviews} from './rc88-review-trial.mjs';
import {projectReviews88} from '../scripts/rc88-evidence.mjs';
import {recheck,selectCases} from './ve-corpus.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import previous from './rc88-repeat.json' with {type:'json'};

test('VE tool exposes no parameters, pins 95 merge-only inputs and excludes hardware',()=>{
 const call=JSON.parse(request88('reviews-rc88').trim().split('\n').at(-1));
 assert.deepEqual(call.params,{name:'bigip_lab_reviews_rc88',arguments:{}});
 assert.equal(isInspection('reviews88'),true);
 assert.deepEqual(expectedReviews().map(r=>r.rows.length),[69,20,6]);
 assert.ok(selectCases('rc88-ve').every(r=>!r.text.includes('vcmp')));
 assert.throws(()=>recheck([], 'rc88-ve',{}));
 assert.throws(()=>recheck([], 'rc87-asm',{}));
});
test('partial, rejected, substituted, reordered and stale reports preserve the hold',()=>{
 const {listings,report,...prior}=previous.settings;
 const r={...prior,profiles:previous.pair.profiles,purpose:'ve-merge',exclusiveWriterProven:false,serviceRecoveryVerified:false,reports:expectedReviews()};
 const now=r.finished+1;
 assert.equal(projectReviews88(r,now).batches,95);
 assert.throws(()=>projectReviews88(r,now+3600000));
 for(const mutate of [v=>v.reports.pop(),v=>v.reports[0].rows.reverse(),v=>v.reports[2].rows[0].status='INCONCLUSIVE',
  v=>v.reports[1].rows[0].sha256='0'.repeat(64),v=>v.profiles.reverse(),v=>v.profiles[0].reason='UNKNOWN',
  v=>v.rollbackVerified=true,v=>v.quarantines=0,v=>v.reentryAuthorized=true]){
  const copy=structuredClone(r);mutate(copy);
  assert.throws(()=>projectReviews88(copy,now));
 }
});
