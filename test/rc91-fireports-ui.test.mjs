import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {fireportsExamples} from '../public/rc91-fireports-examples.mjs';
import {firefixExamples} from '../public/rc91-firefix-examples.mjs';
import {fireportsForInputs,fireportsPair} from '../public/rc91-fireports-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const catalogs={fireports:fireportsExamples(),firefix:firefixExamples()};
const cases=Object.values(catalogs).flat();

test('fixed port previews match the exact service declaration and inventory in both modeled profiles',()=>{
 assert.equal(cases.length,160);
 assert.equal(new Set(cases.map(r=>r.text)).size,cases.length);
 const labels=new Set();
 for(const profile of profiles)for(const {id,text} of cases){
  const base=modeledBaseline(profile),row=fireportsForInputs(base,text,profile);
  const q=row.request;
  assert.equal(row.id,id);
  assert.equal(row.profile,profile);
  assert.equal(row.base,base);
  assert.equal(row.text,text);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(q));
  assert.ok(text.includes('destination /Common/'+q.destination+(row.group==='staged'?'.':':')+q.port+' ip-protocol '+q.protocol+' '));
  assert.ok(text.includes('source { addresses { '+q.source+' }'+(row.source?' '+row.source:'')+' } destination { '+row.target+' }'));
  assert.ok(text.includes('fw-'+row.attachment.toLowerCase()+'-policy /Common/ports91_filter '));
  assert.equal(row.linked,text.includes('rule-list '));
  if(row.definition)assert.ok(text.includes('security firewall port-list '+row.definition+'\n'));
  assert.ok(row.label);
  labels.add(profile+'/'+row.group+'/'+row.label);
  assert.equal(fireportsForInputs(base+' ',text,profile),null);
  assert.equal(fireportsForInputs(base,text+' ',profile),null);
  assert.equal(fireportsForInputs(base,text,'afm,ltm'),null);
 }
 assert.equal(labels.size,profiles.length*cases.length);
});

test('request samples isolate client port changes from listener, omitted port and IP changes',()=>{
 const base=modeledBaseline(profiles[0]);
 for(const {text} of cases){
  const row=fireportsForInputs(base,text,profiles[0]);
  const {request:q,samples}=row;
  assert.ok(Object.isFrozen(samples));
  assert.equal(q.source_port,50000);
  assert.equal(q.destination,row.group==='staged'?'2001:db8:6::98':'198.51.100.98');
  assert.equal(q.port,row.group==='udp'?53:row.group==='waf'?443:80);
  assert.equal(q.protocol,row.group==='udp'?'udp':'tcp');
  assert.equal(q.hostname,q.protocol==='udp'?'':'shop.example.invalid');
  assert.equal(q.uri,q.protocol==='udp'?'':'/shop/cart');
  assert.equal(new Set(samples.map(s=>s.id)).size,samples.length);
  assert.deepEqual(samples[0].request,q);
  for(const {id,request:r} of samples.slice(1)){
   const changed=Object.keys(q).filter(key=>r[key]!==q[key]);
   assert.deepEqual(changed,[id==='other'?'source':id==='listener'?'port':'source_port']);
   if(id==='unknown')assert.equal(Object.hasOwn(r,'source_port'),false);
   if(/^\d+$/.test(id))assert.equal(r.source_port,Number(id));
  }
 }
});

for(const [part,examples] of Object.entries(catalogs))test(part+' corrections require paired refusal and preserve the service and policy placement',async()=>{
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8'));
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.unchanged,true);
 assert.equal(receipt.deploymentEnabled,false);
 assert.equal(receipt.rollbackVerified,false);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.equal(receipt.reports.length,2);
 for(const profile of profiles)for(const [index,{id,text}] of examples.entries()){
  const base=modeledBaseline(profile);
  const [a,b]=receipt.reports.map(report=>report[index][1]);
  assert.equal(a,b,id);
  assert.ok(['ACCEPTED','MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(a),id);
  const rejected=a!=='ACCEPTED';
  const pair=fireportsPair(text);
  assert.equal(Boolean(pair),rejected,id);
  assert.equal(fireportsPair(text+' '),null);
  const comparison=await serviceComparison(base,text,profile);
  assert.equal(Boolean(comparison),rejected,id);
  if(!rejected)continue;
  assert.equal(comparison.eligible,false);
  assert.equal(comparison.deploymentEnabled,false);
  assert.equal(comparison.rollbackVerified,false);
  assert.equal(comparison.text,pair[1]);
  assert.equal(comparison.advice,pair[0]);
  assert.notEqual(text,comparison.text);
  const corrected=fireportsForInputs(base,comparison.text,profile),original=fireportsForInputs(base,text,profile);
  assert.equal(corrected.group,original.group);
  assert.equal(corrected.attachment,original.attachment);
  assert.equal(corrected.linked,original.linked);
  if(text.includes('port-lists ')&&!comparison.text.includes('port-lists '))
   assert.match(comparison.advice,/literal ports.*will not follow shared list updates/);
  assert.deepEqual(corrected.request,original.request);
  assert.equal(fireportsPair(comparison.text),null);
  assert.equal(await serviceComparison(base+' ',text,profile),null);
  assert.equal(await serviceComparison(base,text.replaceAll('ports91_','customer_'),profile),null);
 }
});
