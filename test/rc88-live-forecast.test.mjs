import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {expectedPredictions} from './rc88-prediction-trial.mjs';
import live from './rc88-predictions-live.json' with {type:'json'};
import {ltmExamples} from '../public/rc88-ltm-examples.mjs';

test('the paired MCPD observation covers the exact eleven example byte sequences twice',()=>{
 const {started,finished}=live;
 assert.equal(new Date(finished).toISOString(),'2026-12-23T21:45:24.515Z');
 assert.equal(finished-started,117795);
 const engine=createHash('sha256').update(readFileSync('offline/bin/linux-x86_64/bigip-offline')).digest('hex');
 assert.deepEqual(live,{result:'OBSERVED',status:'HOLD',purpose:'ve-predictions',version:'17.5.1.6',
  build:'0.0.25',started,finished,engine,evidence:'36520f4c1e70d3f986144e9f000e0470fccf0ab3ef1016317045cac7228084cf',
  profiles:[{modules:'asm,ltm',reason:'SOFTWARE_UPDATE_STATUS_ONLY'},{modules:'apm,ltm',reason:'RAW_MATCH'}],
  reports:expectedPredictions(),unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,
  deploymentEnabled:false,recordedAt:new Date(finished).toISOString(),batches:22,accepted:10,rejected:12});
 for(const report of live.reports){
  assert.equal(report.rows.length,ltmExamples.length);
  report.rows.forEach(({sha256,status,codes},i)=>{
   const example=ltmExamples[i];
   assert.equal(createHash('sha256').update(example.text).digest('hex'),sha256);
   assert.equal(status,example.status);
   assert.deepEqual(codes,example.code?[example.code]:[]);
  });
 }
});

import observed from './rc88-ve-forecast.json' with {type:'json'};
import previous from './rc88-ve-repeat.json' with {type:'json'};
import {projectReviews88} from '../scripts/rc88-evidence.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';

test('the paired review run matches all three frozen suites including profile and declaration order',()=>{
 assert.ok(observed.started>live.finished&&observed.started>previous.finished);
 assert.equal(observed.evidence,'71275d3967270226c6ce6c3638c28a69bc5b6412b55851b66d2eed2a1a80728a');
 const {started,finished,evidence,recordedAt,batches,suites,...fixed}=previous;
 const projection=projectReviews88({...fixed,started:observed.started,finished:observed.finished,
  evidence:observed.evidence,reports:expectedReviews()},observed.finished);
 assert.deepEqual(observed,projection);
 assert.deepEqual(observed.suites,suites);
 assert.equal(observed.batches,95);
 assert.deepEqual(observed.suites.map(s=>s.count),[69,20,6]);
});

import second from './rc88-predictions-repeat.json' with {type:'json'};

test('the second observation after input and inverse binding reproduced every paired verdict',()=>{
 const {started,finished,evidence,recordedAt}=second;
 assert.equal(evidence,'ea8adaa878068f3734fdaf79d1f2c601090fd85a7c10a505e49b4e34d4d00875');
 assert.ok(started>observed.finished&&finished>started&&finished-started<1800000);
 assert.equal(recordedAt,new Date(finished).toISOString());
 assert.deepEqual(second,{...live,started,finished,evidence,recordedAt});
});
