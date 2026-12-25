import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {dnswafExamples} from '../public/rc91-dnswaf-examples.mjs';
import {dnswafcustomExamples} from '../public/rc91-dnswafcustom-examples.mjs';
import {dnswafDraft,dnswafForInputs,dnswafComparison} from '../public/rc91-dnswaf-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=dnswafExamples();
const sha=t=>createHash('sha256').update(t).digest('hex');

test('each service binds the full declaration and independently targets web, DNS and policy conditions',()=>{
 assert.equal(new Set(rows.map(r=>r.text)).size,96);
 assert.equal(new Set(rows.map(r=>r.id)).size,96);
 for(const {id,key,group,text} of rows)for(const profile of profiles){
  const draft=dnswafDraft(id,profile);
  assert.equal(draft.text,text);
  assert.equal(draft.deploymentEnabled,false);
  assert.deepEqual(dnswafForInputs(draft.base,text,profile),draft);
  assert.equal(!!draft.warning,key!=='standard');
  assert.equal(draft.domain,key==='different-host'?'other.example.invalid':'shop.example.invalid');
  const sample=Object.fromEntries(draft.samples.map(s=>[s.id,s.request]));
  assert.equal(sample.shop,draft.request);
  assert.deepEqual(sample.shop,{source:'192.0.2.8',protocol:'tcp',destination:'198.51.100.97',port:443,
   hostname:'shop.example.invalid',uri:'/shop/cart'});
  assert.deepEqual(sample.host,{...draft.request,hostname:'other.example.invalid'});
  assert.deepEqual(sample.path,{...draft.request,uri:'/other'});
  for(const {id:kind,request} of draft.samples){
   assert.ok(Object.isFrozen(request));
   if(!['tcp','udp'].includes(kind))continue;
   assert.equal(request.hostname,'');
   assert.equal(request.uri,'');
   assert.equal(request.protocol,kind);
   assert.equal(request.destination,kind==='udp'&&key==='query-alternate'?'203.0.113.54':'203.0.113.53');
   assert.equal(request.port,kind==='udp'&&key==='query-shift'?5353:53);
   assert.ok(text.includes(' destination /Common/'+request.destination+':'+request.port+' ip-protocol '+kind+' '));
  }
  assert.equal(!!sample.udp,key!=='query-duplicate');
  assert.ok(sample.tcp);
  assert.equal(text.includes('http-host host equals'),group==='host');
  assert.equal(draft.rule,key==='route-pool'?'waf91_shop_absent':'waf91_shop');
  assert.equal(draft.guard,key==='missing-guard'?'waf91_absent':'waf91_guard');
  assert.equal(draft.tls,!['no-tls','bad-tls'].includes(key));
 }
});

test('membership, address, priority and port remain distinct from DNS and live health',()=>{
 const entry=key=>dnswafDraft('combined-'+key,profiles[0]).sites;
 for(const key of ['missing-server','missing-virtual','wrong-member'])assert.equal(entry(key)[0].endpoint,null);
 assert.equal(entry('mismatch-address')[0].endpoint,'198.51.100.113:443');
 assert.equal(entry('mismatch-port')[0].endpoint,'198.51.100.97:8443');
 assert.equal(entry('east-only').length,1);
 assert.equal(entry('missing-pool').length,0);
 assert.equal(entry('west-first')[0].side,'west');
 assert.equal(entry('west-first')[0].endpoint,'198.51.100.112:443');
});

test('changed declarations and borrowed baselines cannot reuse presets or reference corrections',async()=>{
 const row=dnswafDraft('combined-missing-guard',profiles[0]);
 for(const values of [[row.base+' ',row.text,row.profile],[row.base,row.text+' ',row.profile],
  [row.base,row.text,profiles[1]],[row.base,row.text,null],[row.base,row.text,'asm,gtm,ltm'],
  [row.base,row.text.replace('shop.example.invalid','edited.example.invalid'),row.profile]]){
  assert.equal(dnswafForInputs(...values),null);
  assert.equal(await dnswafComparison(...values),null);
 }
 assert.throws(()=>dnswafDraft('combined-standard','gtm,ltm'));
 assert.throws(()=>dnswafDraft('missing',profiles[0]));
 for(const control of dnswafcustomExamples()){
  assert.throws(()=>dnswafDraft(control.id,row.profile));
  assert.equal(dnswafForInputs(row.base,control.text,row.profile),null);
  assert.equal(await dnswafComparison(row.base,control.text,row.profile),null);
 }
});

test('every refusal compares only with a separate paired acceptance in the same rule layout',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-dnswaf.json',import.meta.url)));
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
   const {base}=dnswafDraft(id,profile);
   const comparison=await dnswafComparison(base,text,profile);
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
 assert.deepEqual(counts,{accepted:39,corrections:57});
 t.diagnostic(JSON.stringify(counts));
});
