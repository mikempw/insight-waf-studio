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
