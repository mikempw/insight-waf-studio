// In-memory negative MCP checks. Never use an enrolled controller.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {callPlan} from '../lib/plan-mcp.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {hash} from '../lib/live-verify.mjs';
import {request107} from '../lib/request107-inventory.mjs';
import {pairedFileFamilies} from '../public/file-scope107.mjs';
import {qualifiedRequest,requestTrialScope} from '../lib/request107-qualification.mjs';
import {qualifyTransaction} from '../lib/verified-plan.mjs';

const change='studio-file107-request';
const actor=hash('simulated actor'),target=hash('simulated target');
function testController(){
 const db=new DatabaseSync(':memory:'),journal=planJournal(db);
 const host={db,target,actor,confirm:async()=>{},get guest(){assert.fail('Unexpected transport')},
  probe:()=>assert.fail('Unexpected service probe')};
 return {db,journal,host};
}
test('the request lifecycle requires the paired release pin before opening the inspection channel',async()=>{
 const raw='STUDIO107 request apm,ltm ABSENT COMPLETE\n';
 if(pairedFileFamilies.includes('request')){
  assert.equal(qualifiedRequest(request107.create,request107.remove),true);
  const decision=await qualifyTransaction(raw,change);
  assert.equal(decision.requestScope,requestTrialScope);
  assert.equal(decision.undo,request107.remove);
  assert.equal(decision.decision,'REVIEW');
  return;
 }
 const {host,db,journal}=testController();
 try{
  await assert.rejects(qualifyTransaction(raw,change),/FILE107_UNQUALIFIED/);
  await assert.rejects(callPlan('review',{change},host),/FILE107_UNQUALIFIED/);
  const receipt=journal.issue({kind:'wizard-v1',format:2,actor,target,change,undo:request107.remove});
  await assert.rejects(callPlan('deploy',{receipt},host),/FILE107_UNQUALIFIED/);
  assert.equal(journal.read(receipt).stage,'REVIEWED');
 }finally{db.close()}
});

test('an existing unrelated retained receipt cannot be reused to remove an APM policy',async()=>{
 for(const patch of [{},{requestScope:hash('other')} ]){
  const {host,db,journal}=testController();
  try{
   const receipt=journal.issue({kind:'wizard-v1',format:2,actor,target,change,undo:request107.remove,...patch});
   journal.move(receipt,'REVIEWED','DISPATCHING');
   journal.move(receipt,'DISPATCHING','RETAINED');
   await assert.rejects(callPlan('rollback',{receipt},host),/REQUEST_SCOPE/);
   assert.equal(journal.read(receipt).stage,'RETAINED');
  }finally{db.close()}
 }
});
