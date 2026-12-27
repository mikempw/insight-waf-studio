import test from 'node:test';
import assert from 'node:assert/strict';
import qualified from '../evidence/wizard-controller.json' with {type:'json'};
import {pairedWizard} from '../lib/wizard-evidence.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {hash} from '../lib/live-verify.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {profileBatch,attachBatch} from './wizard-profile-qualification.mjs';
import {networkBatches,interfaceBatch} from './wizard-network-qualification.mjs';

const batches={service:[serviceBatch,editBatch,attachBatch],ssl:[profileBatch],network:networkBatches,interface:[interfaceBatch]};
test('both recorded pairs use the fixed command and object lists',()=>matchBatches(qualified.wizard));
function matchBatches(evidence){
 assert.ok(pairedWizard(evidence));
 for(const [group,lines] of Object.entries(batches)){
  const [row]=evidence[group];
  assert.deepEqual(row.proposals,lines.map(hash));
  assert.deepEqual(row.tasks,lines.flatMap(line=>compileProposal(line).map(r=>r.task)));
 }
}

test('synthetic paired wizard record requires both real profiles, full event counts and clean probes',()=>{
 const synthetic={};
 for(const [group,lines] of Object.entries(batches)){
  synthetic[group]=['asm,ltm','apm,ltm'].map(modules=>({
   result:'OBSERVED',status:'OBSERVED',build:'0.0.25',version:'17.5.1.6',modules,cleanup:true,replayRejected:true,productionApproved:false,
   ...(group==='service'?{idle:{status:'OBSERVED',modules,productionApproved:false,intervals:[15,20,25,35],
    samples:Array(8).fill('A'.repeat(16)),elapsedMs:[15000,20000,25000,35000]}}:{}),
   events:[...lines.flatMap(()=>['REVIEWED','RETAINED','RETAINED']),...lines.map(()=>'RESTORED'),'AVAILABLE'],
   proposals:lines.map(hash),tasks:lines.flatMap(line=>compileProposal(line).map(r=>r.task)),
   ...(group==='interface'?{managementChecks:['before','before','after','before'],samples:[]}:{samples:Array(lines.length*4).fill('A'.repeat(16))})
  }));
 }
 matchBatches(synthetic);
 for(const change of [
  e=>e.service[1].idle.samples.pop(),e=>e.service[0].idle.elapsedMs[2]=1000,e=>delete e.service[0].idle,
  e=>delete e.interface, e=>e.ssl.reverse(),e=>e.interface[1].managementChecks.pop(),e=>e.service[0].events.pop(),
  e=>e.network[0].samples.splice(0,1,'B'.repeat(16)), e=>e.service[1].samples.pop(), e=>e.network[0].tasks.pop(),
  e=>e.ssl[1].proposals.splice(0,1,'0'.repeat(64)),e=>e.ssl[1].cleanup=false,e=>e.service[1].productionApproved=true,
  e=>e.service[0].replayRejected=false,e=>e.network[1].status='DIAGNOSTIC',e=>e.network[1].result='NOT_RUN',
  e=>e.interface[0].samples.push('A'.repeat(16))
 ]){
  const copy=structuredClone(synthetic);
  change(copy);
  assert.equal(pairedWizard(copy),false);
 }
});

import {pairedRuns,qualificationDigest} from '../lib/wizard-evidence.mjs';
import {implementation} from '../lib/live-qualification.mjs';
import {readFileSync} from 'node:fs';
import priority from '../evidence/live-1.0.json' with {type:'json'};

test('one adapter receipt binds both priority results and six consecutive paired exercises',()=>{
 const bytes=readFileSync(new URL('../evidence/wizard-controller.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(bytes),qualificationDigest);
 assert.equal(qualified.priorityImplementation,implementation());
 assert.deepEqual(qualified.priority,priority);
 assert.ok(pairedRuns(qualified.qualification));
 for(const change of [
  r=>r.runs.pop(),r=>r.runs.reverse(),r=>r.runs[0].started.pop(),
  r=>r.runs[1].grantDigest=r.runs[0].grantDigest,
  r=>r.runs[1].started[0]=r.runs[0].finished[1],
  r=>r.runs[3].finished[1]=r.runs[3].started[1],
  r=>r.runs[2].managementRestored=false,r=>r.runs[4].baselineMatched=false,
  r=>r.trial='',r=>r.revision=''
 ]){
  const copy=structuredClone(qualified.qualification);
  change(copy);
  assert.equal(pairedRuns(copy),false);
 }
});
