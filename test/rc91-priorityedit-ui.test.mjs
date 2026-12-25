import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';
import {trafficComparison} from '../public/rc91-traffic-builder.mjs';
import {priorityEdit} from '../public/rc91-priority-vectors.mjs';

const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.report=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
const {base,change,rollback}=priorityEdit();
async function inspect(flow){
 ctx.report=null;
 await ctx.onmessage({data:{mode:8,base,change,target:'17.5.1.6\n'+rollback,strict:true,network:'',flow}});
 assert.equal(ctx.report?.mode,'transaction');
 return ctx.report;
}

test('the HTTP replay compares startup and final samples separately, including failed replies',async t=>{
 const saved=globalThis.document;
 t.after(()=>{if(saved)globalThis.document=saved;else delete globalThis.document});
 globalThis.document={createElement(){return {textContent:'',append(...children){
  this.textContent+=children.map(child=>child.textContent).join(' ');
 }}}};
 const original=await inspect(''),snapshot=structuredClone(original);
 const history=JSON.parse(readFileSync('test/rc49-traffic.json','utf8'));
 for(const [i,scenario] of ['normal','fault'].entries()){
  let traced;
  const check=await trafficComparison(scenario,original,base,change,rollback,async text=>{
   const request=JSON.parse(text);
   assert.equal(request.uri,i?'/rc49-health':'/');
   for(const [key,name] of [['before','BEFORE'],['after','CHANGED'],['rollback','REVERTED']]){
    const letters=request.observations[key].map(row=>row.map(sample=>{
     const letter=sample.member==='/Common/qa_backend_a:8443'?'A':'B';
     assert.equal(sample.member,'/Common/qa_backend_'+letter.toLowerCase()+':8443');
     assert.equal(sample.status,i&&letter==='B'?503:200);
     return sample.status===503?'X':letter;
    }).join(''));
    assert.deepEqual(letters,history[i].samples[name]);
   }
   traced=await inspect(text);
   return traced;
  });
  assert.ok(check?.verified);
  assert.equal(check.failed,Boolean(i));
  if(i)assert.equal(check.hold,true);
  assert.match(check.panel.textContent,/Mixed startup/);
  assert.match(check.panel.textContent,/A · 16 HTTP 200/);
  assert.match(check.panel.textContent,i?/B · 16 HTTP 503/:/B · 16 HTTP 200/);
  assert.equal(check.panel.textContent.includes('Recorded failure'),Boolean(i));
  assert.deepEqual(original,snapshot);
  for(const corrupt of [
   t=>t.applied=true,t=>t.native_verified=true,t=>t.target_version='17.5.0',
   t=>t.change_report.sha256.baseline='stale',t=>t.change_report.sha256.proposal='stale',
   t=>t.change_report.sha256.rollback='stale',t=>t.flow.request.path='/other',
   t=>t.flow.rollback.matches_modeled_path=false,t=>t.flow.review=false,
   t=>t.flow.after.priority.active_count=2,t=>t.flow.after.priority.active_members.reverse().pop(),
   t=>t.flow.after.members[0].priority_active=true,t=>t.flow.before.members[1].priority_group=15,
   t=>t.rollback_gate.verified=false,t=>t.status='FAIL',t=>t.flow.status='NOT_RUN',
   t=>t.flow.observations.traffic_verified=true,t=>t.flow.observations.committed_recovery=true,
   t=>t.flow.observations.before.all_matched=true,t=>t.flow.observations.after.final_2xx=Boolean(i),
   t=>t.flow.observations.rollback.rounds.pop(),t=>t.flow.observations.before.rounds[0].unexpected=0,
   t=>t.flow.observations.after.rounds[0].http_statuses['200']=7
  ]){
   const copy=structuredClone(traced);
   corrupt(copy);
   assert.equal(await trafficComparison(scenario,original,base,change,rollback,()=>copy),null,String(corrupt));
  }
 }
});

test('no historical result for a changed transaction or incomplete undo',async()=>{
 const tx=await inspect(''),inspectNever=()=>assert.fail('unexpected trace');
 for(const args of [
  ['other',tx,base,change,rollback],['normal',tx,base+'\n',change,rollback],
  ['normal',tx,base,change+' ',rollback],['fault',tx,base,change,rollback.trim()],
  ['normal',{...tx,strict:false},base,change,rollback],
  ['fault',{...tx,manual_rollback:{...tx.manual_rollback,matches_baseline:false}},base,change,rollback]
 ])assert.equal(await trafficComparison(...args,inspectNever),null);
});
