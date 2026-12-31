import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {splitWaf107} from './waf107-split.mjs';
import {rehearseWafGraph107,archivedWafGraph107} from './waf107-graph.mjs';

const archive={version:'1.07',trials:[1,2].map(slot=>JSON.parse(readFileSync(
 new URL('../evidence/waf-107-split-'+slot+'.json',import.meta.url),'utf8')))};
const spec=splitWaf107();
const denied=(candidate,evidence=archive)=>
 assert.throws(()=>rehearseWafGraph107(candidate,evidence),/WAF_GRAPH_UNCONFIRMED/);

test('both pinned split observations match the two-step declared inverse and retain the historical holds',()=>{
 const graph=archivedWafGraph107();
 assert.deepEqual(graph,rehearseWafGraph107(spec,archive));
 assert.equal(graph.scope,'SPLIT_DECLARED_GRAPH_ONLY');
 assert.equal(graph.fixedGraphRollbackVerified,true);
 assert.deepEqual(graph.trials.map(t=>t.slot),[1,2]);
 for(const row of graph.trials){
  assert.equal(row.historicalStrictService,'REVIEW');
  assert.equal(row.historicalOfflineRollbackVerified,false);
  assert.deepEqual(row.observedPostStateInverses,['CLEAN','CLEAN']);
  assert.deepEqual(row.model,{
   attachedModel:'f06992f623bbae0ba746d8ff672d6efcc2122169df43a8406508bb8d1e06b9ae',
   detachedModel:'ee9d1a72dd565143b8694d8deea66f4e6208b310fc1dde6745b3618722177a32',
   restoredModel:'ce8f4e5f4a593e6959382109b4e3e5423a9bd7732b78372b7c4afe867e1dd253',
   serviceInverse:archive.trials[row.slot-1].result.inverse,serviceDeletes:6,retainedParent:true,parentDeletes:1
  });
 }
 for(const key of ['deviceDumpReplayed','trafficVerified','policyContentVerified','deploymentEnabled'])
  assert.equal(graph[key],false);
});
test('declared graph and parent identity must match, including the baseline and direction',()=>{
 for(const alter of [
  x=>x.modules='asm',x=>x.build='0.0.26',x=>x.version='17.5.1.5',
  x=>x.detached.change=x.detached.change.replace('disabled','enabled'),
  x=>x.detached.declaration=x.detached.declaration.replace('qa_guard','other'),
  x=>x.service.base=x.detached.base,x=>x.service.base+=x.service.change,
  x=>x.service.change=x.service.change.replace('qa_guard }','other }'),
  x=>x.service.change=x.service.change.replace('192.0.2.81','192.0.2.82'),
  x=>x.service.change=x.service.change.replace('/Common/serverssl','/Common/other'),
  x=>x.service.change=x.service.change.replace('\n','\n'+x.detached.declaration),
  x=>x.service.change+=x.service.change,x=>x.service.mode='transaction',
  x=>x.service.rollback+='\n'+x.detached.rollback,x=>x.detached.rollback=x.service.rollback,
  x=>x.deploymentEnabled=true
 ]){
  const altered=structuredClone(spec);
  alter(altered);
  denied(altered);
 }
});
function* permutations(items,prefix=[]){
 if(!items.length)yield prefix.join('\n');
 for(const key of items)yield*permutations(items.filter(k=>k!==key),[...prefix,key]);
}
test('only the exact observed deletion order is matched among all 720 permutations',()=>{
 const keys=spec.service.rollback.split('\n');
 let total=0;
 const changeOrder=rollback=>({...spec,service:{...spec.service,rollback}});
 for(const rollback of permutations(keys)){
  if(rollback===spec.service.rollback)assert.equal(rehearseWafGraph107(changeOrder(rollback),archive).fixedGraphRollbackVerified,true);
  else denied(changeOrder(rollback));
  total++;
 }
 assert.equal(total,720);
 for(const key of keys)denied(changeOrder(keys.filter(k=>k!==key).join('\n')));
});
test('no duplicate, swapped or altered slot, replay status, cleanup or approval can be substituted',()=>{
 for(const change of [
  x=>x.trials.reverse(),x=>x.trials[1]=x.trials[0],x=>x.trials.pop(),
  x=>x.trials[0].result.inverse='0'.repeat(64),x=>x.trials[0].result.postStateInverses[0]='REVIEW',
  x=>x.trials[1].result.enforcementModes[1]='blocking',x=>x.trials[1].result.strictService='PASS',
  x=>x.trials[0].result.offlineRollbackVerified=true,x=>x.trials[1].result.productionApproved=true,
  x=>x.trials[0].result.policyUnchanged=false,x=>x.trials[0].result.cleanup=false,
  x=>x.trials[1].result.reconciled=true,x=>x.trials[1].baselineMatched=false
 ]){
  const edited=structuredClone(archive);
  change(edited);
  denied(spec,edited);
 }
});
