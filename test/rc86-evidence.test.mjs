import {test} from 'node:test';
import assert from 'node:assert/strict';
import {project86} from '../scripts/rc86-evidence.mjs';
import {parseCorpus} from './ve-corpus.mjs';
import {cases86} from './rc86-cases.mjs';
import {reviewRun} from '../public/readiness.mjs';
import previous from './rc82-live.json' with {type:'json'};
import drift from './rc73-live.json' with {type:'json'};

test('a complete dry run cannot become a recovery or re-entry decision',()=>{
 const transcript=cases86().map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n');
 const report={...parseCorpus(transcript,'rc86-asm'),rollbackVerified:false,deploymentEnabled:false};
 const at=Date.parse(previous.recordedAt)+1000;
 const example={before:drift,report,after:structuredClone(drift)};
 const result=project86(previous,example,at);
 assert.equal(result.review.accepted,69);
 assert.deepEqual(result.review.rows.map(r=>r.sha256),cases86().map(c=>c.sha256));
 assert.equal(result.review.differentProvisioning,32);
 assert.equal(result.review.historicalRecoveryVerified,false);
 assert.equal(result.review.reentryAuthorized,false);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.runtimeRestorations,0);
 assert.throws(()=>project86(previous,example,at-1001));
 for(const change of [
  x=>x.report.rows.pop(),x=>x.report.rows.reverse(),
  x=>x.report.rows[2].status='MCPD_REJECTED',x=>x.report.rows[10].sha256='0'.repeat(64),
  x=>x.report.provisioned.push('gtm'),x=>x.report.unchanged=false,x=>x.report.rollbackVerified=true,
  x=>x.before.profiles[0].historicalBaselineMatched=true,x=>x.after.quarantines=0,
  x=>x.after.deploymentEnabled=true,x=>delete x.after
 ]){
  const sample=structuredClone(example);
  change(sample);
  assert.throws(()=>project86(previous,sample,at));
 }
});

test('the shipped release summary matches the ordered VE receipts',async()=>{
 const {default:live}=await import('./rc86-live.json',{with:{type:'json'}});
 const {review,recordedAt,version,build,merge,batches,negativeControls}=live;
 assert.deepEqual(review.rows,cases86().map(({index,sha256})=>({index,sha256,status:'ACCEPTED',exit:0,codes:[]})));
 assert.deepEqual(reviewRun,{recordedAt,version,build,declarations:merge.length,batches,negativeControls,
  review:{accepted:review.accepted,differentProvisioning:review.differentProvisioning}});
 assert.deepEqual(live.merge,previous.merge);
 assert.deepEqual(live.suites,previous.suites);
 assert.equal(live.rollbackVerified,false);
 assert.equal(live.deploymentEnabled,false);
 assert.equal(review.historicalRecoveryVerified,false);
 assert.equal(review.reentryAuthorized,false);
 assert.equal(review.unchanged,true);
});
