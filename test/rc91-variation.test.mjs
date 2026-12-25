import test from 'node:test';
import assert from 'node:assert/strict';
import {variationAudit} from '../scripts/rc91-variation-audit.mjs';
import {profiles} from '../scripts/rc91-matrix.mjs';
import {predict} from './rc91-paired-services.mjs';
import {novelExamples} from '../public/rc91-novel-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

test('each service forecast is scored against the original paired observations before any tuning',async()=>{
 const {report,distinct,trafficVerified,committedRecovery,deploymentEnabled}=await variationAudit();
 assert.equal(distinct,198);
 assert.deepEqual([trafficVerified,committedRecovery,deploymentEnabled],[false,false,false]);
 assert.deepEqual(report.novel.first,{total:144,accepted:84,rejected:60,correct:76,unknown:68,disagreements:0,falsePasses:0,falseFailures:0,verified:40,review:44});
 assert.deepEqual(report.novel.now,{...report.novel.first,verified:61,review:23,unknown:0,correct:144});
 for(const [part,total,accepted] of [['holdout',144,96],['repairs',108,108]]){
  const {first,now}=report[part];
  assert.equal(first.total,total);
  assert.equal(first.accepted,accepted);
  assert.equal(first.correct,total);
  if(part==='holdout'){
   assert.equal(first.verified,32);
   assert.deepEqual(now,{...first,verified:68,review:28});
  }else{
   assert.deepEqual([first.verified,first.review],[72,36]);
   assert.deepEqual(now,{...first,verified:81,review:27});
  }
 }
});

test('an advisory follows declared service endpoints and profiles without inheriting appliance evidence',async()=>{
 const {text}=novelExamples().find(r=>r.id==='combined-novel-pool');
 for(const profile of profiles){
  const base=modeledBaseline(profile),target='17.5.1.6';
  const change=text.replace(/198\.51\.100\.\d+:\d+ /,'10.44.2.1:80 ')
   .replaceAll(/192\.0\.2\./g,'10.44.3.').replaceAll(/:\d+ \{ address/g,':65535 { address');
  const r=await predict({base,change,target});
  assert.equal(r.strict,'REVIEW');
  assert.equal(r.result.prediction,'ACCEPTANCE_POSSIBLE');
  assert.equal(r.result.code,'SNAT_SERVICE');
  assert.equal(r.nativeVerified||r.eligible||r.deploymentEnabled,false);
  for(const modified of [
   change.replace('10.44.2.1:80','10.44.2.1:080'),
   change.replace('10.44.2.1:80','127.0.0.1:80'),
   change.replace('10.44.2.1:80','224.0.0.1:80'),
   change.replace(':65535 ',':65534 '),
   change.replace('10.44.2.1',change.match(/address (10\.44\.3\.\d+)/)[1]),
   change.replace('10.44.2.1',change.match(/members \{ (203\.0\.113\.\d+)/)[1]),
   change.replace(' context clientside ',' context serverside '),
   change.replace(' /Common/clientssl { context clientside }',''),
   change.replace('10.44.3.','10.44.4.'),
  ]){
   assert.notEqual(change,modified);
   const p=await predict({base,change:modified,target});
   assert.notEqual(p.result.code,'SNAT_SERVICE');
   assert.equal(p.eligible,false);
  }
 }
});
