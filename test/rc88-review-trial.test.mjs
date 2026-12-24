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

import {mkdtempSync,rmSync,writeFileSync,utimesSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {collect88} from '../scripts/rc88-evidence.mjs';
import published from './rc88-ve-live.json' with {type:'json'};

test('a full 95-row receipt fits the VE-only limit and matches the projected publication',{skip:process.platform!=='linux'},t=>{
 const {recordedAt,batches,suites,...summary}=published;
 const receipt={...summary,reports:expectedReviews()};
 const text=JSON.stringify(receipt);
 assert.ok(text.length>16384&&text.length<24576);
 const dir=mkdtempSync(join(tmpdir(),'ve-receipt-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const save=(name,value)=>{
  const path=join(dir,name);
  writeFileSync(path,value,{mode:0o600});
  utimesSync(path,receipt.finished/1000,receipt.finished/1000);
 };
 save('reviews.json',text);
 assert.deepEqual(collect88(dir,receipt.finished+1000,'reviews'),published);
 save('reviews.json',text.padEnd(24577));
 assert.throws(()=>collect88(dir,receipt.finished+1000,'reviews'));
 save('reviews.json',text.replace('ACCEPTED','REJECTED'));
 assert.throws(()=>collect88(dir,receipt.finished+1000,'reviews'));
});

import repeated from './rc88-ve-repeat.json' with {type:'json'};

test('the second attended pair matches all 95 declarations without adding service or rollback credit',()=>{
 assert.ok(repeated.started>published.finished);
 assert.notEqual(repeated.evidence,published.evidence);
 const {started,finished,evidence,recordedAt,batches,suites,...fixed}=published;
 const replay=projectReviews88({...fixed,started:repeated.started,finished:repeated.finished,
  evidence:repeated.evidence,reports:expectedReviews()},repeated.finished);
 assert.deepEqual(repeated,replay);
 assert.equal(repeated.batches,95);
 assert.deepEqual(repeated.suites,suites);
 assert.deepEqual(repeated.suites.map(s=>s.count),[69,20,6]);
});

import candidate from './rc91-ve-merge.json' with {type:'json'};
test('RC.91 paired merge receipt preserves the 95 earlier outcomes and both holds',()=>{
 assert.ok(candidate.started>repeated.finished);
 assert.ok(![published.evidence,repeated.evidence].includes(candidate.evidence));
 const {recordedAt,batches,suites,...summary}=candidate;
 assert.deepEqual(projectReviews88({...summary,reports:expectedReviews()},summary.finished),candidate);
 assert.deepEqual(suites,repeated.suites);
 assert.equal(batches,95);
 assert.ok(summary.profiles.every(p=>p.reason==='SOFTWARE_UPDATE_STATUS_ONLY'));
 assert.equal(summary.rollbackVerified,false);
 assert.equal(summary.deploymentEnabled,false);
});
