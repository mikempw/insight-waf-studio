import {runInNewContext} from 'node:vm';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {gatewaysExamples} from '../public/rc91-gateways-examples.mjs';
import {gatewaycustomExamples} from './rc91-gatewaycustom-examples.mjs';
import {gatewayDraft,gatewayForInputs,gatewayComparison} from '../public/rc91-gateways-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=gatewaysExamples();
const sha=t=>createHash('sha256').update(t).digest('hex');

test('both listeners target the correct network and preserve all declared routes and memberships',()=>{
 assert.equal(new Set(rows.map(r=>r.id)).size,72);
 assert.equal(new Set(rows.map(r=>r.text)).size,72);
 for(const {id,key,group,text} of rows)for(const profile of profiles){
  const draft=gatewayDraft(id,profile);
  assert.equal(draft.text,text);
  assert.equal(draft.deploymentEnabled,false);
  assert.deepEqual(gatewayForInputs(draft.base,text,profile),draft);
  assert.equal(!!draft.warning,key!=='standard');
  assert.equal(draft.request.destination,'192.0.2.91');
  assert.equal(draft.request.source,'192.0.2.9');
  assert.equal(draft.request.vlan,'/Common/gw91_outside');
  assert.equal(draft.request.port,group==='http'?80:443);
  assert.equal(draft.request.hostname,key==='no-http'?'':'shop.example.invalid');
  assert.equal(draft.snat,['none','snat'].includes(key)?key:key==='implicit'?'omitted':'automap');
  assert.equal(draft.mode,key==='excluded'?'disabled':'enabled');
  assert.equal(draft.vlan,key==='ingress'?'gw91_inside':key==='vip-vlan'?'gw91_absent':'gw91_outside');
  assert.equal(draft.vlans.length,key==='vlan-missing'?1:2);
  assert.equal(draft.members.length,2);
  assert.equal(draft.self.length,key==='back-missing'?1:2);
  assert.equal(draft.routes.length,['connected','no-route'].includes(key)?0:
   ['split','specific','specific-front','tie'].includes(key)?2:1);
  for(const [name,ip] of draft.members)assert.ok(text.includes('/Common/'+name+':8080 { address '+ip+' }'));
  for(const [name,ip,vlan] of draft.self)
   assert.ok(text.includes(name+' { address '+ip+' vlan /Common/'+vlan+' allow-service none }'));
  for(const [name,net,gw] of draft.routes)assert.ok(text.includes(name+' { network '+net+' gw '+gw+' }'));
  assert.equal(draft.samples.length,draft.vlans.length);
  assert.ok(Object.isFrozen(draft.request));
  if(draft.samples.length===2)assert.deepEqual(draft.samples[1].request,{...draft.request,vlan:'/Common/gw91_inside'});
 }
});

test('routes, source restrictions and proposed gateway addresses are exact comparison inputs',async()=>{
 const row=gatewayDraft('http-outside',profiles[0]);
 for(const values of [[row.base+' ',row.text,row.profile],[row.base,row.text+' ',row.profile],
  [row.base,row.text,profiles[1]],[row.base,row.text,null],[row.base,row.text,'asm,gtm,ltm'],
  [row.base,row.text.replace('198.18.0.2','198.18.0.3'),row.profile],
  [row.base,row.text.replace('source 192.0.2.0/24','source 192.0.2.0/25'),row.profile],
  [row.base,row.text.replace(' allow-service none',''),row.profile]]){
  assert.equal(gatewayForInputs(...values),null);
  assert.equal(await gatewayComparison(...values),null);
 }
 assert.throws(()=>gatewayDraft('http-standard','gtm,ltm'));
 assert.throws(()=>gatewayDraft('missing',profiles[0]));
 for(const control of gatewaycustomExamples()){
  assert.throws(()=>gatewayDraft(control.id,row.profile));
  assert.equal(gatewayForInputs(row.base,control.text,row.profile),null);
  assert.equal(await gatewayComparison(row.base,control.text,row.profile),null);
 }
});

test('every refusal compares only with a separate paired acceptance in the same listener group',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-gateways.json',import.meta.url)));
 assert.equal(record.inputs,sha(JSON.stringify(rows.map(r=>sha(r.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.equal(record.deploymentEnabled,false);
 assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
 const counts={accepted:0,corrections:0};
 for(const [i,{id,group,text}] of rows.entries()){
  const accepted=record.reports.every(report=>report[i][1]==='ACCEPTED');
  const refused=record.reports.every(report=>['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(report[i][1]));
  assert.ok(accepted||refused,id);
  for(const profile of profiles){
   const {base}=gatewayDraft(id,profile);
   const comparison=await gatewayComparison(base,text,profile);
   if(accepted){assert.equal(comparison,null,id);continue}
   assert.ok(comparison?.advice,id);
   const j=rows.findIndex(row=>row.text===comparison.text);
   assert.ok(j>=0&&i!==j);
   assert.equal(rows[j].group,group);
   assert.ok(record.reports.every(report=>report[j][1]==='ACCEPTED'));
   assert.equal(comparison.sha256,sha(comparison.text));
   assert.ok(['PASS','REVIEW'].includes(comparison.strict));
   assert.ok(Object.isFrozen(comparison));
   for(const key of ['eligible','deploymentEnabled','rollbackVerified'])assert.equal(comparison[key],false);
  }
  counts[accepted?'accepted':'corrections']++;
 }
 assert.deepEqual(counts,{accepted:36,corrections:36});
 t.diagnostic(JSON.stringify(counts));
});

test('implicit self IP access blocks deployment even with a verified modeled inverse',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const inspect=async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
 const rows=gatewaycustomExamples().filter(r=>r.key.startsWith('omit-'));
 assert.equal(rows.length,6);
 for(const {text:change} of rows)for(const modules of profiles){
  const input={base:modeledBaseline(modules),modules,change,version:'17.5.1.6',build:'0.0.25'};
  const proof=await acceptedReview(input,inspect);
  assert.equal(proof,null);
  const args={mode:1,base:input.base,change,strict:true,target:input.version,network:''};
  const tx=await inspect(args);
  assert.equal(tx.status,'PASS');
  assert.equal(tx.rollback_gate.verified,true);
  assert.equal(tx.native_verified,false);
  assert.equal(tx.change_report.decision,'BLOCK');
  const hazard=tx.change_report.factors.find(f=>f.code==='SELF_SERVICE_SCOPE');
  assert.equal(hazard.points,80);
  assert.match(hazard.reason,/Self IP service access is implicit/);
  const incomplete=tx.generated_rollback.script.split('\n').slice(1).join('\n');
  const bad=await inspect({...args,mode:9,target:input.version+'\n'+incomplete});
  assert.equal(bad.status,'FAIL');
  assert.equal(bad.rollback_gate.verified,false);
 }
});
