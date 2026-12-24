import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {priorityCases} from './rc91-priority-cases.mjs';
import {weightCases} from './rc91-weight-cases.mjs';
import {tierDraft,tierDraftForText} from '../public/rc91-priority-builder.mjs';
import {serviceComparison,capacityComparison} from '../public/rc91-service-comparison.mjs';

const parts=['tiers','weights'];
const samples=[priorityCases(),weightCases()];

test('every rejected pool has an exact accepted alternative with the same service',async()=>{
 const receipts=await Promise.all(parts.map(readObservation));
 const all=samples.flatMap((rows,k)=>rows.map(row=>({...row,outcomes:receipts[k].reports.map(r=>r[row.index])})));
 assert.equal(new Set(all.map(r=>r.sha256)).size,197);
 const labels=new Set();
 for(const {module,text,outcomes} of all){
  const id=module.split('/')[1];
  const row=tierDraftForText(text);
  assert.equal(row.id,id);
  assert.ok(!row.label.includes('undefined')&&row.group);
  labels.add(row.group+'/'+row.label);
  assert.equal(tierDraftForText(text+'\n'),null);
  for(const profile of profiles){
   const draft=tierDraft(id,profile);
   assert.ok(Object.isFrozen(draft)&&!draft.deploymentEnabled);
   assert.equal(draft.text,text);
   const pair=await serviceComparison(draft.base,text,profile);
   if(outcomes.every(o=>o[1]==='ACCEPTED')){
    assert.equal(pair,null,id);
    continue;
   }
   assert.ok(pair&&Object.isFrozen(pair)&&!pair.eligible&&!pair.deploymentEnabled&&!pair.rollbackVerified,id);
   const fixed=all.find(r=>r.sha256===pair.sha256);
   assert.equal(pair.text,fixed.text);
   assert.deepEqual(fixed.outcomes,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   assert.equal(text.trimEnd().split('\n').at(-1),pair.text.trimEnd().split('\n').at(-1));
   const weighted=text.match(/load-balancing-mode weighted-least-connections-(node|member)/);
   if(weighted)assert.ok(pair.text.includes(weighted[0]),id);
   assert.equal(await serviceComparison(draft.base,text+'\n',profile),null);
   assert.equal(await serviceComparison(draft.base+'\n',text,profile),null);
  }
 }
 assert.equal(labels.size,197);
 assert.throws(()=>tierDraft('unknown',profiles[0]));
 assert.throws(()=>tierDraft('minimum-1','__proto__'));
});

test('configuration and inverse success alone do not clear an empty eligible set',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const profile of profiles)for(const variant of ['disabled','down','forced']){
  const {base,text}=tierDraft('all-'+variant,profile);
  await ctx.onmessage({data:{mode:1,base,change:text,target:'17.5.1.6',network:'',strict:true,
   flow:JSON.stringify({source:'192.0.2.12',destination:'198.51.100.95',port:80,protocol:'tcp'})}});
  const r=ctx.tx;
  assert.equal(r.change_report.decision,'BLOCK');
  assert.ok(r.change_report.factors.some(f=>f.code==='NO_BACKEND'));
  assert.equal(r.flow.after.outcome,'NO_CANDIDATES');
  assert.equal(r.flow.after.priority.active_count,0);
  assert.equal(r.flow.after.priority.threshold_met,false);
  assert.equal(r.native_verified,false);
 }
});

test('197 pool inputs on each profile retain exact outcomes and separate recovery coverage',async()=>{
 const r=await serviceAudit(false,parts);
 assert.deepEqual([r.accepted,r.rejected],[288,106]);
 assert.deepEqual(r.comparisons.tiers,{counts:{ACCEPTED:256,INPUT_REJECTED:16,MCPD_REJECTED:16,SYNTAX_REJECTED:30},
  priorFalsePass:0,priorDisagreements:0,priorUnknown:12});
 assert.deepEqual(r.comparisons.weights,{counts:{ACCEPTED:32,INPUT_REJECTED:8,MCPD_REJECTED:36},
  priorFalsePass:0,priorDisagreements:0,priorUnknown:0});
 assert.deepEqual([r.verified,r.negativeControls,r.rehearsals.total,r.rehearsals.structural],[272,1360,16,16]);
 assert.equal(Object.keys(r.corrections).length,53);
 assert.ok(Object.values(r.corrections).every(n=>n===2));
 for(const flag of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(r[flag],false);
});

test('only exact accepted capacity controls offer the healthy baseline comparison',async()=>{
 for(const profile of profiles){
  let shown=0;
  for(const {text,module} of samples[0]){
   const {base}=tierDraft(module.split('/')[1],profile);
   const pair=await capacityComparison(base,text,profile);
   if(!pair)continue;
   assert.match(module,/^priority\/(?:minimum-(?:4|255|256|65535|65536|2147483647|2147483648|4294967295)|all-(?:disabled|down|forced))$/);
   assert.equal(pair.text,tierDraft('minimum-1',profile).text);
   assert.equal(pair.strict,'PASS');
   assert.ok(!pair.eligible&&!pair.deploymentEnabled&&!pair.rollbackVerified);
   assert.equal(await capacityComparison(base,text+'\n',profile),null);
   assert.equal(await capacityComparison(base+'\n',text,profile),null);
   shown++;
  }
  assert.equal(shown,11);
 }
});
