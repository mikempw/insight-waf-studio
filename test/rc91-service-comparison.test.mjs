import test from 'node:test';
import assert from 'node:assert/strict';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';

await prepareFull();
for(const part of ['links','contexts','listeners','explicit']){
 test(part+' comparisons require both exact rejection and paired acceptance of the replacement',async()=>{
  const record=await readObservation(part);
  const minimal=part==='contexts'?await readObservation('listeners'):null;
  const cases=selectCases('rc88-full-asm-'+part);
  for(const modules of profiles){
   const base=modeledBaseline(modules);
   for(const {index,text,module} of cases){
    const pair=await serviceComparison(base,text,modules);
    const [family,id]=module.split('/');
    if(record.reports.some(rows=>rows[index][1]!=='MCPD_REJECTED')){
     assert.equal(pair,null,module);
     continue;
    }
    const reference=family!=='listener'?cases.find(r=>r.module===family+'/'+(id==='web-no-http'?'web-http':'forward')):
     part==='listeners'?cases[index+1]:index<233?cases[index<227?224:228]:
     selectCases('rc88-full-asm-listeners')[2*(index-233)+1];
    assert.ok(pair&&Object.isFrozen(pair),module);
    assert.equal(pair.text,reference.text);
    assert.equal(pair.sha256,reference.sha256);
    const controls=minimal&&index>=233?minimal:record;
    for(const rows of controls.reports)assert.deepEqual(rows[reference.index],[0,'ACCEPTED']);
    assert.equal(pair.eligible,false);
    assert.equal(pair.deploymentEnabled,false);
    assert.equal(pair.rollbackVerified,false);
    assert.equal(await serviceComparison(base,text+'\n',modules),null);
    assert.equal(await serviceComparison(base+'\n',text,modules),null);
    assert.equal(await serviceComparison(base,text,'ltm'),null);
   }
  }
 });
}

test('all four paired service trials preserve independent acceptance and rollback decisions',async()=>{
 const audit=await serviceAudit();
 assert.deepEqual([audit.accepted,audit.rejected],[244,800]);
 assert.deepEqual(Object.values(audit.corrections).reduce((sum,n)=>sum+n,0),800);
 assert.deepEqual([audit.verified,audit.negativeControls,audit.rehearsals.structural],[44,176,200]);
 assert.equal(audit.rehearsals.total,200);
 assert.deepEqual(Object.fromEntries(Object.entries(audit.comparisons).map(([part,r])=>
  [part,[r.priorFalsePass,r.priorDisagreements,r.priorUnknown]])),
  {explicit:[0,0,32],listeners:[8,8,0],links:[0,0,0],contexts:[56,292,32]});
 for(const flag of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(audit[flag],false);
});
