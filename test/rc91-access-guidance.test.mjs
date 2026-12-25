import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {accessGuidance} from '../public/verification.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {mergeForecast} from '../public/rc91-merge-forecast.mjs';
import {accessprobeCases} from './rc91-accessprobe-cases.mjs';
import {readObservation} from '../scripts/rc91-matrix.mjs';

const model={TextEncoder,TextDecoder,atob,postMessage:r=>model.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),model);
async function verify(modules,change){
 const base=modeledBaseline(modules);
 await model.onmessage({data:{mode:1,base,change,network:'',target:'17.5.1.6',strict:true}});
 const tx=structuredClone(model.result);
 const evidence=await recordedMerge(base,change,modules,'17.5.1.6',tx);
 assert.equal(evidence.record,undefined);
 assert.equal(evidence.eligible,false);
 assert.equal(evidence.match,false);
 const prediction=evidence.comparison;
 assert.equal(prediction.source,'MODEL_ONLY');
 assert.equal(prediction.reason,'NO_MATCH');
 assert.equal(prediction.decision,'UNKNOWN');
 assert.ok(!prediction.nativeVerified&&!prediction.deploymentEnabled&&!prediction.eligible);
 const scope=await mergeForecast(tx,base,change,modules);
 assert.equal(scope?.source,'STRICT_MODEL');
 const prior=structuredClone(tx);
 const advice=accessGuidance(tx,scope);
 assert.deepEqual(tx,prior);
 return {base,tx,scope,advice};
}

test('independent APM validation never creates an editor receipt or upgrades a service hold',async()=>{
 const record=await readObservation('accessprobe');
 assert.deepEqual(record.reports[0],record.reports[1]);
 const observed={ACCEPTED:0,APM_LOG_WARNING:0,MCPD_REJECTED:0};
 let modeled=0;
 for(const modules of ['asm,ltm','apm,ltm'])for(const {index,text} of accessprobeCases()){
  const decision=record.reports[0][index][1];
  observed[decision]++;
  const {tx,advice}=await verify(modules,text);
  assert.equal(tx.change_report.decision,'BLOCK');
  if(decision==='MCPD_REJECTED'){
   assert.equal(tx.status,'FAIL');
   assert.deepEqual(advice,[]);
   continue;
  }
  const titles=advice.map(([title])=>title);
  assert.equal(titles.includes('Choose an APM log setting'),decision==='APM_LOG_WARNING');
  assert.equal(titles.includes('Check the logout page'),index%20===4);
  assert.equal(titles.includes('Check the modeled baseline'),modules==='asm,ltm'||index>=40);
  assert.equal(titles.includes('Check the WAF attachment'),index>=40);
  assert.equal(titles.includes('Test the iRule'),index>=20&&index<40);
  assert.ok(titles.includes('Check the access path'));
  if(tx.status==='PASS'){
   assert.equal(modules,'apm,ltm');
   assert.equal(decision,'ACCEPTED');
   assert.ok(tx.rollback_gate.verified&&titles.includes('Modeled removal only'));
   assert.ok(tx.change_report.factors.some(f=>f.code==='APM_PAIR'&&f.points===80));
   modeled++;
  }else{
   assert.equal(tx.status,'REVIEW');
   assert.ok(!tx.rollback_gate.verified&&titles.includes('Verify APM recovery'));
  }
 }
 assert.deepEqual(observed,{ACCEPTED:54,APM_LOG_WARNING:6,MCPD_REJECTED:60});
 assert.equal(modeled,18);
});

test('access guidance follows model findings on unseen object names without reusing stale advice',async()=>{
 const change=accessprobeCases()[19].text.replaceAll(/shop91_|path91_/g,'acct_');
 const profile='apm,ltm';
 const {base,tx,scope,advice}=await verify(profile,change);
 assert.ok(advice.some(([,v])=>v.includes('log-settings { /Common/default-log-setting }')));
 assert.ok(!JSON.stringify(advice).includes('acct_'));
 assert.deepEqual(accessGuidance(tx,await mergeForecast(tx,base,change+' ',profile)),[]);
 assert.deepEqual(accessGuidance({...tx,mode:'transaction'},scope),[]);
 assert.deepEqual(accessGuidance({...tx,strict:false},scope),[]);
 const updated=change.replace('access-policy /Common/acct_policy }',
   'access-policy /Common/acct_policy log-settings { /Common/default-log-setting } }');
 assert.notEqual(updated,change);
 const next=await verify(profile,updated);
 assert.ok(!next.advice.some(([title])=>title==='Choose an APM log setting'));
 assert.equal(next.tx.change_report.decision,'BLOCK');
});
