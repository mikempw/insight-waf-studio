import {test} from 'node:test';
import assert from 'node:assert/strict';
import {previousBuild,currentBuild,controllerMatches,planBuild,pairedTransactions,planQualification} from '../lib/plan-qualification.mjs';
import {existsSync,readFileSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import qualified from '../evidence/wizard-controller.json' with {type:'json'};
import current from '../evidence/mcp-controller.json' with {type:'json'};
import latest from '../evidence/portable-controller.json' with {type:'json'};
import record from '../evidence/live-plans.json' with {type:'json'};

test('an altered controller launcher or receipt handler invalidates the packaged build',()=>{
 assert.ok(controllerMatches());
 for(const file of ['package.json','package-lock.json','studio.mjs','studio-mcp.mjs','scripts/studio-plans.mjs','scripts/studio-live.mjs',
  'lib/controller-store.mjs','lib/action-tools.mjs','delivery/controller.mjs','delivery/service.mjs',
  'delivery/ledger.mjs','delivery/sidecar.mjs','delivery/workflows.cjs','delivery/binary.mjs',
  'delivery/package.json','delivery/package-lock.json','delivery/temporal.mjs','delivery/postgres.mjs']){
  assert.equal(controllerMatches(path=>path===file?'changed':
   readFileSync(new URL('../'+path,import.meta.url),'utf8').replaceAll('\r\n','\n')),false);
 }
});

test('both enrolled VE results and the tested build are required for the Studio adapter',()=>{
 assert.equal(previousBuild,qualified.implementation);
 assert.equal(planBuild(),currentBuild);
 assert.notEqual(previousBuild,currentBuild);
 assert.equal(qualified.previous,current.implementation);
 assert.deepEqual(qualified.results,current.results);
 assert.deepEqual(qualified.service,current.service);
 assert.equal(current.previous,latest.implementation);
 assert.deepEqual(current.service,latest.service);
 assert.deepEqual(current.results,record.results);
 assert.equal(latest.previous,record.implementation);
 assert.ok(pairedTransactions(latest.service,true));
 assert.equal(planQualification(),['linux','win32'].includes(process.platform)&&process.arch==='x64'&&existsSync(nativePath));
 for(const service of [false,true]){
  const pair=service?record.service:record.results;
  assert.ok(pairedTransactions(pair,service));
  assert.equal(pairedTransactions(pair,!service),false);
  assert.equal(pairedTransactions([pair[0],pair[0]],service),false);
  for(const mutate of [
   row=>row.phases.pop(),row=>row.samples[0]='B'.repeat(16),row=>row.cleanup=false,
   row=>row.replayRejected=false,row=>row.proposals.reverse(),row=>row.productionApproved=true
  ]){
   const copy=structuredClone(pair);
   mutate(copy[1]);
   assert.equal(pairedTransactions(copy,service),false);
  }
 }
});
