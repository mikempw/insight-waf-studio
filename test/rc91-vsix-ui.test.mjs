import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {gatewaysExamples} from '../public/rc91-gateways-examples.mjs';
import {vsixExamples} from '../public/rc91-vsix-examples.mjs';
import {vsixcustomExamples} from './rc91-vsixcustom-examples.mjs';
import {gatewayDraft,gatewayForInputs,gatewayComparison} from '../public/rc91-gateways-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=vsixExamples();
const sha=t=>createHash('sha256').update(t).digest('hex');

test('IPv6 uses TCP listener addresses, intact route prefixes and the correct ingress VLAN',()=>{
 assert.equal(new Set(rows.map(r=>r.text)).size,96);
 assert.equal(new Set(rows.map(r=>r.id)).size,96);
 for(const {id,key,group,text} of rows)for(const profile of profiles){
  const draft=gatewayDraft(id,profile,'ipv6');
  assert.equal(draft.family,'ipv6');
  assert.equal(draft.text,text);
  assert.equal(draft.deploymentEnabled,false);
  assert.deepEqual(gatewayForInputs(draft.base,text,profile),draft);
  assert.equal(!!draft.warning,key!=='standard');
  assert.equal(draft.warning?.includes('/25')??false,false);
  assert.deepEqual(draft.request,{source:'2001:db8:91::11',destination:'2001:db8:91::90',
   port:group==='http'?80:443,protocol:'tcp',vlan:'/Common/vsix91_outside',
   hostname:key==='no-http'?'':'shop.example.invalid',uri:key==='no-http'?'':'/shop'});
  assert.ok(text.includes('destination /Common/'+draft.request.destination+'.'+draft.request.port+' '));
  assert.equal(draft.members.length,2);
  for(const [name,address] of draft.members){
   assert.ok(text.includes('/Common/'+name+':8080 { address '+address+' }'));
   assert.ok(text.includes('ltm node /Common/'+name+' { address '+address+' }'));
  }
  assert.equal(draft.origin,'vsix91_origin');
  assert.equal(draft.routes.length,text.split('net route ').length-1);
  for(const [name,net,gw] of draft.routes)assert.ok(text.includes(name+' { network '+net+' gw '+gw+' }'));
  for(const [name,ip,vlan] of draft.self)
   assert.ok(text.includes(name+' { address '+ip+' vlan /Common/'+vlan+' allow-service none }'));
  assert.equal(draft.samples.length,draft.vlans.length);
  if(draft.samples.length===2)assert.deepEqual(draft.samples[1].request,{...draft.request,vlan:'/Common/vsix91_inside'});
 }
});

test('identical scenario names cannot switch families, defaults or comparison inputs',async()=>{
 const profile=profiles[0];
 for(const row of gatewaysExamples()){
  const ipv4=gatewayDraft(row.id,profile);
  assert.equal(ipv4.family,'ipv4');
  assert.equal(ipv4.text,row.text);
  const ipv6=rows.find(v=>v.id===row.id);
  if(!ipv6)assert.throws(()=>gatewayDraft(row.id,profile,'ipv6'));
  else assert.notEqual(ipv4.text,ipv6.text);
 }
 assert.throws(()=>gatewayDraft('http-host',profile));
 assert.throws(()=>gatewayDraft('http-standard',profile,'ipv7'));
 const {text,base}=gatewayDraft('https-override',profile,'ipv6');
 for(const control of vsixcustomExamples()){
  assert.equal(gatewayForInputs(base,control.text,profile),null);
  assert.equal(await gatewayComparison(base,control.text,profile),null);
 }
 for(const args of [[base,text+' ',profile],[base+' ',text,profile],[base,text,profiles[1]],
  [base,text.replace('/128','/127'),profile],[base,text.replace('::90.443','::90:443'),profile],
  [base,text.replace('2001:db8:92::3','2001:db8:92::4'),profile]]){
  assert.equal(gatewayForInputs(...args),null);
  assert.equal(await gatewayComparison(...args),null);
 }
});

test('every refusal compares only with a separate paired acceptance in the same listener group',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-vsix.json',import.meta.url)));
 assert.equal(record.inputs,sha(JSON.stringify(rows.map(r=>sha(r.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.equal(record.deploymentEnabled,false);
 assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
 const counts={accepted:0,corrections:0};
 const {vsixPair}=await import('../public/rc91-vsix-alternatives.mjs');
 for(const row of [...gatewaysExamples(),...vsixcustomExamples()])assert.equal(vsixPair(row.text),null);
 for(const [i,{id,group,text}] of rows.entries()){
  const accepted=record.reports.every(report=>report[i][1]==='ACCEPTED');
  const refused=record.reports.every(report=>['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(report[i][1]));
  assert.ok(accepted||refused,id);
  assert.equal(vsixPair(text+' '),null);
  const pair=vsixPair(text);
  if(accepted)assert.equal(pair,null,id);
  else{
   assert.equal(pair[0],text);
   assert.ok(Object.isFrozen(pair));
  }
  for(const profile of profiles){
   const {base}=gatewayDraft(id,profile,'ipv6');
   const comparison=await gatewayComparison(base,text,profile);
   if(accepted){assert.equal(comparison,null,id);continue}
   assert.equal(comparison?.advice,pair[2],id);
   assert.equal(comparison.text,pair[1],id);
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
 assert.deepEqual(counts,{accepted:42,corrections:54});
 t.diagnostic(JSON.stringify(counts));
});
