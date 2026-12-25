import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {availabilityDraft,availabilityBatch,availabilityReview,adminForInputs,adminPair} from '../public/rc91-availability-builder.mjs';
import {availabilityVectors,availabilityEdit} from '../public/rc91-availability-vectors.mjs';
import {adminFlagsExamples} from '../public/rc91-adminflags-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {serviceComparison,capacityComparison} from '../public/rc91-service-comparison.mjs';

const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function inspect(row,flow,undo=row.undo){
 ctx.tx=null;
 await ctx.onmessage({data:{mode:undo?8:7,strict:true,base:row.base,change:row.proposal,
  target:'17.5.1.6'+(undo?'\n'+undo:''),network:'',flow}});
 return ctx.tx;
}
function useDocument(t){
 const original=globalThis.document;
 t.after(()=>{if(original)globalThis.document=original;else delete globalThis.document});
 globalThis.document={createElement(){return {textContent:'',append(...children){
  this.textContent+=children.map(v=>v.textContent).join(' ');
 }}}};
}

test('availability examples preserve the complete batch and split only designated supplied inverses',()=>{
 const rows=availabilityVectors();
 assert.equal(rows.length,52);
 for(const {id,commands} of rows){
  const batch=availabilityDraft(id,'batch');
  assert.equal(batch.proposal,commands.join('\n'));
  assert.equal(batch.base+batch.undo,'');
  assert.equal(availabilityBatch(batch.proposal).unavailable,/-(both-down|both-disabled|mixed)$/.test(id));
  assert.equal(availabilityBatch(batch.proposal+' '),null);
  if(commands.length===8){
   assert.throws(()=>availabilityDraft(id,'edit'));
   continue;
  }
  const edit=availabilityDraft(id,'edit');
  assert.equal(edit.base,availabilityEdit(id).base);
  const supplied=/-(inverse|wrong)$/.test(id);
  assert.equal(edit.proposal,commands.slice(8,supplied?9:undefined).join('\n'));
  assert.equal(edit.undo,supplied?commands[9]+'\n':'');
  assert.equal(availabilityBatch(edit.proposal),null);
 }
 assert.throws(()=>availabilityDraft('four-member-disable','other'));
 assert.throws(()=>availabilityDraft('other','batch'));
});

test('file examples retain their address family and never inherit TMSH evidence',()=>{
 const rows=adminFlagsExamples();
 assert.equal(rows.length,52);
 for(const profile of ['asm,ltm','apm,ltm'])for(const {id,text} of rows){
  const base=modeledBaseline(profile),draft=adminForInputs(base,text,profile);
  assert.equal(draft.id,id);
  assert.equal(draft.request.destination,id.startsWith('six-')?'2001:db8:77::3':'198.18.77.3');
  assert.equal(draft.request.vlan,undefined);
  assert.equal(adminForInputs(base,text+' ',profile),null);
  assert.equal(adminForInputs(base+'\n',text,profile),null);
  assert.equal(adminForInputs(base,text,'none'),null);
  assert.equal(availabilityBatch(text),null);
  for(const capacity of [false,true]){
   const pair=adminPair(text,capacity);
   assert.equal(!!pair,capacity?/-(all-down|mixed)$/.test(id):id.endsWith('-invalid-session'),id);
   assert.equal(adminPair(text+' ',capacity),null);
   if(pair){
    assert.notEqual(text,pair[1]);
    assert.equal(adminForInputs(base,pair[1],profile).family,draft.family);
    assert.equal(capacity,/-(all-down|mixed)$/.test(id));
   }
  }
 }
});

test('modeled file requests use explicit administrative flags and leave uncertain member choices unresolved',async()=>{
 for(const profile of ['asm,ltm','apm,ltm'])for(const {id,text:change} of adminFlagsExamples()){
  const base=modeledBaseline(profile),{request}=adminForInputs(base,change,profile);
  ctx.tx=null;
  await ctx.onmessage({data:{mode:1,base,change,target:'17.5.1.6',strict:true,network:'',flow:JSON.stringify(request)}});
  const tx=ctx.tx,path=tx.flow.after;
  assert.equal(tx.native_verified,false,id);
  if(id.endsWith('-invalid-session')){
   assert.equal(tx.forward_status,'FAIL',id);
   assert.equal(path,null,id);
   continue;
  }
  const flags=path.availability;
  if(id.endsWith('-base')){
   assert.equal(flags,undefined,id);
   continue;
  }
  assert.equal(flags.native_verified,false,id);
  assert.equal(flags.health_verified,false,id);
  assert.equal(flags.traffic_verified,false,id);
  if(/-(invalid-state|excluded|unhealthy)$/.test(id)){
   assert.equal(flags.status,'UNRESOLVED',id);
   assert.deepEqual(flags.members.map(row=>row.candidate),[null,null],id);
   assert.equal(path.priority.active_groups,null,id);
   continue;
  }
  const empty=/-(all-down|mixed)$/.test(id);
  const standby=/-(parent|child|disabled|down|offline)$/.test(id);
  assert.equal(path.outcome,empty?'NO_CANDIDATES':'POOL',id);
  assert.deepEqual(path.priority.active_groups,empty?[]:standby?[5]:[10],id);
  assert.equal(flags.status,'CONFIGURED',id);
  assert.deepEqual(flags.members.map(row=>row.candidate),[!empty&&!standby,!empty],id);
 }
});

test('only exact paired alternatives address refused session syntax and empty pools',async()=>{
 const rows=adminFlagsExamples();
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-adminflags.json','utf8'));
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.rollbackVerified,false);
 assert.equal(receipt.deploymentEnabled,false);
 for(const {modules:profile} of receipt.profiles){
  const base=modeledBaseline(profile);
  for(const [i,{id,text}] of rows.entries()){
   const refused=id.endsWith('-invalid-session'),empty=/-(all-down|mixed)$/.test(id);
   for(const report of receipt.reports)assert.equal(report[i][1],refused?'SYNTAX_REJECTED':'ACCEPTED');
   for(const [check,expect] of [[serviceComparison,refused],[capacityComparison,empty]]){
    const comparison=await check(base,text,profile);
    assert.equal(!!comparison,expect,id);
    if(!expect)continue;
    assert.equal(comparison.eligible,false);
    assert.equal(comparison.rollbackVerified,false);
    assert.equal(comparison.deploymentEnabled,false);
    const target=adminForInputs(base,comparison.text,profile);
    assert.equal(target.id,refused?id.replace('-invalid-session','-disabled'):
      id.split('-')[0]+(id.endsWith('-mixed')?'-node-disabled':'-node-offline'));
    const index=rows.findIndex(r=>r.id===target.id);
    for(const report of receipt.reports)assert.equal(report[index][1],'ACCEPTED');
    assert.equal(await check(base+' ',text,profile),null);
    assert.equal(await check(base,text+' ',profile),null);
   }
  }
 }
});

test('a service hold is independent of modeled rollback and either level can exclude a member',async t=>{
 useDocument(t);
 for(const {id,commands} of availabilityVectors()){
  if(commands.length===8)continue;
  const row=availabilityDraft(id,'edit'),{base,proposal,undo}=row,tx=await inspect(row);
  const snapshot=structuredClone(tx);
  const result=await availabilityReview(tx,id,base,proposal,undo,async (flow,script)=>{
   assert.equal(script,undo||tx.generated_rollback.script);
   assert.deepEqual(JSON.parse(flow),row.request);
   return inspect(row,flow,script);
  });
  assert.deepEqual(tx,snapshot);
  if(/-(monitor|runtime|invalid-state|invalid-session|wrong-port|missing-node)$/.test(id)){
   assert.equal(result,null,id);
   continue;
  }
  const wrong=id.endsWith('-wrong'),empty=/-(both-disabled|both-down|mixed)$/.test(id);
  assert.equal(result?.verified,id.endsWith('-inverse'),id);
  assert.equal(result.empty,empty,id);
  assert.equal(result.hold,empty||wrong,id);
  assert.equal(tx.rollback_gate.verified,!wrong,id);
  const text=result.panel.textContent;
  assert.match(text,/A at priority 10/);
  assert.match(text,empty?/No candidates for new connections/:/B at priority 5/);
  if(wrong)assert.match(text,/leaves state user-down/);
  if(id.endsWith('-parent'))assert.match(text,/A · Excluded by node/);
  if(id.endsWith('-child'))assert.match(text,/A · Excluded by member/);
  assert.match(text,/connection draining/);
 }
});

test('changed data, conflicting administrative sources and stale service traces withhold comparison',async t=>{
 useDocument(t);
 for(const id of ['four-node-inverse','six-member-disable','four-both-disabled']){
  const row=availabilityDraft(id,'edit'),{base,proposal,undo}=row,original=await inspect(row);
  const trace=await inspect(row,JSON.stringify(row.request),undo||original.generated_rollback.script);
  for(const [b,p,u] of [[base+' ',proposal,undo],[base,proposal+' ',undo],[base,proposal,undo+' ']]){
   assert.equal(await availabilityReview(original,id,b,p,u,()=>assert.fail('unexpected trace')),null);
  }
  for(const mutate of [
   tx=>tx.applied=true,tx=>tx.strict=false,tx=>tx.native_verified=true,tx=>tx.rollback_gate.verified=false,
   tx=>tx.change_report.sha256.rollback=null,tx=>tx.change_report.sha256.baseline='old',
   tx=>tx.change_report.sha256.proposal='old',tx=>tx.flow.request.vlan='other',
   tx=>tx.flow.after.availability.health_verified=true,tx=>tx.flow.before.availability.traffic_verified=true,
   tx=>tx.flow.after.availability.members[0].candidate=true,tx=>tx.flow.after.availability.members[0].disabled_by=null,
   tx=>tx.flow.after.members.reverse(),tx=>tx.flow.after.priority.active_count=2,
   tx=>tx.flow.after.priority.native_verified=true,tx=>tx.flow.rollback.trace=null
  ]){
   const copy=structuredClone(trace);
   mutate(copy);
   assert.equal(await availabilityReview(original,id,base,proposal,undo,()=>copy),null,String(mutate));
  }
 }
});
