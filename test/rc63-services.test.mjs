import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {services} from './rc63-services.mjs';
import {prefixScript} from './rc60-prefix.mjs';
import {dualUndo} from './rc29-network.mjs';
import {change,undo} from './rc49-service.mjs';
import {isInspection} from './rc57-authority.mjs';
import {serviceIds,stages,serviceQualification} from '../lib/service-qualification.mjs';
import live from './rc63-live.json' with {type:'json'};
import archive from './rc50-live.json' with {type:'json'};

test('the approved matrix covers the same six operations on every fixed service',()=>{
 const rows=services();
 assert.equal(rows.length,24);
 const suite=createHash('sha256').update(JSON.stringify(rows.map(x=>x.commands))).digest('hex');
 for(const row of live)assert.equal(row.suite,suite);
 for(const id of serviceIds){
  const group=rows.filter(row=>row.id===id);
  assert.deepEqual(group.map(r=>r.stage),stages);
  const setup=group[0].commands;
  assert.equal(setup.length,8);
  assert.equal(setup[7].includes('clientssl'),id.endsWith('tls'));
  assert.equal(setup[7].includes('2001:db8:'),id.startsWith('v6'));
  assert.ok(setup[6].includes('priority-group 5'));
  for(const [i,suffix] of [[],[change],[change,undo]].entries()){
   assert.deepEqual(group[i*2].commands,setup.concat(suffix));
   assert.deepEqual(group[i*2+1].commands,setup.concat(suffix,dualUndo));
  }
 }
 assert.equal(isInspection('services63'),true);
 assert.equal(isInspection('services63-write'),false);
 const script=prefixScript('',true);
 assert.equal(script.match(/^check [0-9]+ /gm).length,24);
 assert.doesNotMatch(script,/submit cli transaction|tmsh -q (create|modify|delete)/);
});

test('stage validation, archived HTTP service recovery and live qualification remain separate',()=>{
 const r=serviceQualification(live,archive);
 assert.equal(r.acceptedBatches,48);
 assert.equal(r.currentRuntimeRequired,8);
 assert.equal(r.currentRuntimeRestorations,0);
 assert.equal(r.productionQualified,false);
 assert.equal(r.cases.filter(c=>c.previousHttpTrial==='RC50').length,2);
 assert.ok(r.cases.every(c=>c.currentRuntime==='UNTESTED'&&!c.deploymentEnabled));
});

test('reject missing tests, replayed profiles, misleading status and incomplete traffic observations',()=>{
 for(const mutate of [
  r=>r.pop(),r=>r[0]=r[1],r=>r[0].accepted.pop(),r=>r[1].accepted.reverse(),
  r=>r[0].rollbackVerified=true,r=>r[1].unchanged=false,r=>r[1].result='APPLIED',
  r=>r[1].suite='a'.repeat(64),r=>r[0].deploymentEnabled=true,
  (_,a)=>a.pair[0].devices[1].samples.restored='A'.repeat(15),
  (_,a)=>a.pair[0].devices[1].events.pop(),(_,a)=>a.pair[0].devices.reverse().pop()
 ]){
  const rows=structuredClone(live),history=structuredClone(archive);
  mutate(rows,history);
  assert.throws(()=>serviceQualification(rows,history));
 }
});
