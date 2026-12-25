import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {iroutesExamples} from '../public/rc91-iroutes-examples.mjs';
import {iroutecustomExamples} from './rc91-iroutecustom-examples.mjs';
import {irouteDraft,irouteForInputs,irouteComparison} from '../public/rc91-iroutes-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=iroutesExamples();
const sha=t=>createHash('sha256').update(t).digest('hex');

test('each rule is displayed as a static declaration with its own event, transport and members',()=>{
 assert.equal(new Set(rows.map(r=>r.id)).size,96);
 assert.equal(new Set(rows.map(r=>r.text)).size,96);
 for(const {id,key,group,text} of rows)for(const profile of profiles){
  const draft=irouteDraft(id,profile);
  assert.equal(draft.text,text);
  assert.equal(draft.deploymentEnabled,false);
  assert.deepEqual(irouteForInputs(draft.base,text,profile),draft);
  assert.equal(!!draft.warning,key!=='standard');
  assert.equal(draft.event,group==='client'?'CLIENT_ACCEPTED':'HTTP_REQUEST');
  assert.equal(draft.test,group==='path'?'Path starts with /shop':group==='host'?'Host equals shop.example.invalid':'Unconditional');
  assert.ok(text.includes('when '+draft.event+' { '));
  assert.equal(draft.request.destination,'198.51.100.98');
  assert.equal(draft.request.port,draft.ssl?443:80);
  assert.equal(draft.request.protocol,key==='udp'||key==='udp-http'?'udp':'tcp');
  assert.equal(draft.action,key==='same-pool'?'ir91_main':['missing-pool','detached-pool'].includes(key)?'ir91_absent':'ir91_shop');
  assert.equal(draft.fallback,key==='no-default'?undefined:key==='missing-default'?'ir91_absent':'ir91_main');
  assert.equal(draft.bindings,key.startsWith('detached')?'Detached':key==='missing-rule'?'ir91_absent':
   key==='duplicate'?'ir91_choose ir91_choose':'ir91_choose');
  assert.ok(text.includes('/Common/'+draft.transport+' { }'));
  const samples=Object.fromEntries(draft.samples.map(r=>[r.id,r.request]));
  assert.equal(samples.shop,draft.request);
  assert.ok(Object.isFrozen(samples.shop));
  if(draft.request.protocol==='tcp'&&text.includes('/Common/http {')){
   assert.equal(samples.shop.hostname,'shop.example.invalid');
   assert.equal(samples.shop.uri,'/shop/cart');
   assert.deepEqual(samples.path,{...samples.shop,uri:'/other'});
   assert.deepEqual(samples.host,{...samples.shop,hostname:'other.example.invalid'});
  }else{
   assert.equal(draft.samples.length,1);
   assert.equal(samples.shop.hostname,'');
   assert.equal(samples.shop.uri,'');
  }
 }
});

test('changed rule bodies, missing profiles or borrowed baselines cannot reuse presets and corrections',async()=>{
 const row=irouteDraft('host-missing-pool',profiles[0]);
 for(const values of [[row.base+' ',row.text,row.profile],[row.base,row.text+' ',row.profile],
  [row.base,row.text,profiles[1]],[row.base,row.text,null],[row.base,row.text,'asm,gtm,ltm'],
  [row.base,row.text.replace('shop.example.invalid','edited.example.invalid'),row.profile],
  [row.base,row.text.replace('ir91_absent','ir91_changed'),row.profile]]){
  assert.equal(irouteForInputs(...values),null);
  assert.equal(await irouteComparison(...values),null);
 }
 assert.throws(()=>irouteDraft('path-standard','gtm,ltm'));
 assert.throws(()=>irouteDraft('missing',profiles[0]));
 for(const control of iroutecustomExamples()){
  assert.throws(()=>irouteDraft(control.id,row.profile));
  assert.equal(irouteForInputs(row.base,control.text,row.profile),null);
  assert.equal(await irouteComparison(row.base,control.text,row.profile),null);
 }
});

test('every refusal compares only with a separate paired acceptance in the same rule layout',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-iroutes.json',import.meta.url)));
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
   const {base}=irouteDraft(id,profile);
   const comparison=await irouteComparison(base,text,profile);
   if(accepted){assert.equal(comparison,null,id);continue}
   assert.ok(comparison?.advice,id);
   const j=rows.findIndex(row=>row.text===comparison.text);
   assert.ok(j>=0&&i!==j);
   assert.equal(rows[j].group,group);
   assert.ok(record.reports.every(report=>report[j][1]==='ACCEPTED'));
   assert.equal(comparison.sha256,sha(comparison.text));
   assert.equal(comparison.strict,rows[j].key==='detached'?'REVIEW':'PASS',id);
   assert.ok(Object.isFrozen(comparison));
   for(const key of ['eligible','deploymentEnabled','rollbackVerified'])assert.equal(comparison[key],false);
  }
  counts[accepted?'accepted':'corrections']++;
 }
 assert.deepEqual(counts,{accepted:40,corrections:56});
 t.diagnostic(JSON.stringify(counts));
});
