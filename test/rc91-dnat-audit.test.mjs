import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {dnatIndex} from '../scripts/rc91-protocol-index.mjs';
import {dnatAudit} from '../scripts/rc91-dnat-audit.mjs';
import {checkTranslationRollback} from '../scripts/rc91-dnat-rollback.mjs';

test('the paired capture cannot lose a diagnostic, alter a row or authorize a deployment',()=>{
 const read=()=>JSON.parse(readFileSync('test/rc91-ve-dnat.json'));
 const encode=r=>JSON.stringify(r,null,2)+'\n';
 const {index}=dnatIndex(encode(read()));
 assert.equal(Object.keys(index.rows).length,48);
 assert.equal(index.unchanged,true);
 assert.equal(index.validationOnly,true);
 for(const key of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified','reentryAuthorized'])
  assert.equal(index[key],false);
 for(const change of [
  r=>r.reports[0].reverse(),
  r=>r.reports[1].pop(),
  r=>r.reports[1].find(v=>v[2])[2]=null,
  r=>r.profiles.reverse(),
  r=>r.unchanged=false,
  r=>r.deploymentEnabled=true
 ]){
  const record=read();
  change(record);
  assert.throws(()=>dnatIndex(encode(record)));
 }
});

test('full batch predictions, TMSH refusals and partial reversals are checked separately',async()=>{
 const result=await dnatAudit();
 assert.deepEqual(result.perProfile,{accepted:34,mcpd:2,staging:12,initialUnknown:16,initialMismatch:0,
  initialFalsePass:0,matched:48,reviews:2,verified:8,wrong:8,omitted:6});
 assert.equal(result.pairedObservations,96);
 assert.equal(result.trafficVerified,false);
 assert.equal(result.committedRecovery,false);
 assert.equal(result.deploymentEnabled,false);
});

test('all generated inverses restore the right baseline and detect an omitted object or a wrong flag',async()=>{
 const result=await checkTranslationRollback();
 assert.deepEqual(result,{reports:298,create:32,edit:18,noChange:8,omissions:128,mutations:24,held:38});
});

test('both VEs refused noncanonical translation values before MCPD submission',async()=>{
 const {wordAudit}=await import('../scripts/rc91-dnat-audit.mjs');
 const r=await wordAudit();
 assert.equal(r.pairedObservations,60);
 assert.deepEqual(r.perProfile,{accepted:4,staging:26,originalUnknown:26,strictFalseRejections:0,held:0});
});
