// Exact listener exercise, recorded discarded checks and in-memory negative
// MCP dispatch only. Never connect to a guest or probe a live service.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {reviewListener107} from '../lib/listener107-review.mjs';
import {planRequest,callPlan} from '../lib/plan-mcp.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {listener107} from '../public/listener-scope107.mjs';
import {listenerVectors,listenerFixture} from './listener107-survey.mjs';
import {listenerLifecycleProgram} from './listener107-lifecycle.mjs';

const vectors=listenerVectors(),{commands,undo}=vectors.at(-1);
const request={change:commands.join('\n'),undo:undo.join('\n')};
const held={message:'LISTENER_SCOPE'};

test('the six-command listener model matches the lifecycle, three commit boundaries and each recovery prefix',()=>{
 const report=reviewListener107(request);
 assert.equal(report.status,'MODEL_ONLY');
 assert.equal(report.proposal,hash(listener107.change));
 assert.equal(report.inverse,hash(listener107.undo));
 assert.deepEqual(report.stages.map(s=>[s.from,s.to]),[['EMPTY','NET'],['NET','POOL'],['POOL','LIVE']]);
 assert.deepEqual(report.requiredRollback,['LIVE','POOL','NET','EMPTY']);
 for(const key of ['rollbackVerified','trafficVerified','productionApproved','deploymentEnabled'])assert.equal(report[key],false);
 for(const [i,{forward,remove,undoThroughBaseline}] of report.stages.entries()){
  assert.equal(forward,hash(commands.slice(i*2,i*2+2).join('\n')));
  assert.equal(remove,hash(undo.slice(4-2*i,6-2*i).join('\n')));
  assert.equal(undoThroughBaseline,hash(undo.slice(4-2*i).join('\n')));
 }
 const ref={name:'F5BIGIP1',modules:'gtm,ltm',disposableCopy:true,
  ...Object.fromEntries(['running','saved','boot','target','config','point'].map(k=>[k,hash('synthetic '+k)]))};
 const body=listenerLifecycleProgram(ref);
 for(const [key,rows] of [['forward',commands],['undo',undo]])
  assert.ok(body.includes(key+'=('+rows.map(s=>"'"+s+"'").join(' ')+')'));
 let cursor=-1;
 for(const line of [
  'original_gtm=$(gtm_bytes) && state EMPTY && sleep 15 && state EMPTY',
  'sample BEFORE && state EMPTY','apply_pair NETWORK EMPTY','capture NET','network=$expected',
  'batch "${undo[4]}" "${undo[5]}" && state NET','apply_pair FALLBACK NET','capture POOL','pool=$expected',
  'batch "${undo[2]}" "${undo[3]}" && state POOL','apply_pair LISTEN POOL','capture LIVE',
  'batch "${undo[0]}" "${undo[1]}" && state LIVE','sample ACTIVE && state LIVE',
  'apply_pair UNLISTEN LIVE','expected=$pool','state POOL','apply_pair UNFALLBACK POOL',
  'expected=$network','state NET','apply_pair UNNETWORK NET','expected=$first',
  'state EMPTY && gtm_settled','sample AFTER && state EMPTY'
 ]){
  const index=body.indexOf(line,cursor+1);
  assert.ok(index>cursor,line);cursor=index;
 }
});

test('both pinned discarded checks explain why single-transaction deployment stays blocked',()=>{
 const text=readFileSync(new URL('../evidence/listener-107-controls.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(text),'6ac16dc360a6f333a6b3efa3b44a10f255fb604e7b352b1a674c96ff84fab621');
 const {trials}=JSON.parse(text);
 assert.deepEqual(trials.map(t=>t.slot),[1,2]);
 for(const {result:r} of trials){
  assert.equal(r.scope,listenerFixture());
  assert.equal(r.status,'DISCARDED');
  assert.equal(r.validationOnly,true);
  assert.deepEqual(r.checks.at(-1),{id:'lab-both',forward:'CLEAN',combined:'SUBMIT_FAILURE'});
  assert.equal(r.rollbackVerified,false);
  assert.equal(r.deploymentEnabled,false);
 }
});

test('no substituted listener, partial rollback, address, injected claim or stage can qualify',()=>{
 for(const row of vectors.slice(0,-1))
  assert.throws(()=>reviewListener107({change:row.commands.join('\n'),undo:row.undo.join('\n')}),held);
 for(const [name,lines] of [['change',commands],['undo',undo]]){
  for(const [i,line] of lines.entries()){
   for(const altered of [lines.toSpliced(i,1),lines.toSpliced(i,0,line),lines.with(i,line+' '),lines.with(i,line.replace('qa','other'))])
    assert.throws(()=>reviewListener107({...request,[name]:altered.join('\n')}),held);
  }
  for(const value of [lines,lines.toReversed().join('\n'),lines.join('\r\n'),lines.join('\n')+'\n'])
   assert.throws(()=>reviewListener107({...request,[name]:value}),held);
 }
 for(const value of [null,listener107,{...request,deploymentEnabled:true},{...request,completed:3},
  {...request,change:request.change.replace('198.18.77.6','198.18.77.7')},{...request,undo:request.undo.split('\n').slice(2).join('\n')}])
  assert.throws(()=>reviewListener107(value),held);
 assert.throws(()=>reviewListener107(request,true),held);
});

test('MCP cannot dispatch the service, listener subsets, inverse, or fixed identifier',async()=>{
 for(const change of [listener107.id,request.change,request.undo,commands.slice(-2).join('\n'),...commands.slice(-2)]){
  assert.throws(()=>compileProposal(change));
  assert.throws(()=>planRequest('review',{change}));
  await assert.rejects(callPlan('review',{change},{confirm:()=>assert.fail('unexpected confirmation')}),
   /UNSUPPORTED_TASK|EXTENDED_SINGLE_OPERATION/);
 }
 assert.throws(()=>requireExtendedQualification([{...listener107,command:request.change}]),/EXTENDED_UNQUALIFIED/);
 for(const action of ['deploy','rollback'])assert.throws(()=>planRequest(action,request),/RECEIPT/);
 // Retain independent support for scopes that have their own evidence.
 for(const change of [commands.slice(0,2).join('\n'),commands[2],commands[3]])
  assert.deepEqual(planRequest('review',{change}).arguments,{change});
});

test('a stale reviewed or retained journal never opens a device or advances the ledger',async()=>{
 for(const action of ['deploy','rollback']){
  const db=new DatabaseSync(':memory:');
  try{
   const actor=hash('synthetic actor'),target=hash('synthetic target'),journal=planJournal(db);
   const receipt=journal.issue({kind:'wizard-v1',format:2,actor,target,...request});
   const stage=action==='deploy'?'REVIEWED':'RETAINED';
   if(action==='rollback'){
    journal.move(receipt,'REVIEWED','DISPATCHING');
    journal.move(receipt,'DISPATCHING','RETAINED');
   }
   const host={db,actor,target,confirm:async()=>{},get guest(){assert.fail('unexpected guest')},probe:()=>assert.fail('unexpected probe')};
   await assert.rejects(callPlan(action,{receipt},host),{message:'EXTENDED_SINGLE_OPERATION'});
   assert.equal(journal.read(receipt).stage,stage);
  }finally{db.close()}
 }
});
