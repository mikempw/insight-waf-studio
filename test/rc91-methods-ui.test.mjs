import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {methodsExamples} from '../public/rc91-methods-examples.mjs';
import {methodguardExamples} from '../public/rc91-methodguard-examples.mjs';
import {methodsForInputs,methodsPair} from '../public/rc91-methods-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';

const profiles=['asm,ltm','apm,ltm'];
const controls={methods:methodsExamples(),methodguard:methodguardExamples()};
const all=Object.values(controls).flat();

test('method preview binds the service, WAF action, default request and exact modeled inventory',()=>{
 assert.equal(all.length,152);
 assert.equal(new Set(all.map(row=>row.id)).size,152);
 assert.equal(new Set(all.map(row=>row.text)).size,152);
 const labels=new Set();
 for(const profile of profiles)for(const {id,text} of all){
  const base=modeledBaseline(profile),row=methodsForInputs(base,text,profile);
  assert.equal(row.id,id);
  assert.equal(row.base,base);
  assert.equal(row.profile,profile);
  assert.equal(row.text,text);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.request));
  assert.equal(row.tls,text.includes('clientssl '));
  assert.equal(row.waf,text.includes('asm policy '));
  assert.equal(row.fallback==='disable',text.includes('{ asm disable }'));
  assert.equal(row.fallback==='guard',text.split('asm enable policy').length===3);
  assert.ok(text.includes('conditions { 0 { '+row.condition+' }'));
  labels.add([profile,row.group,row.fallback,row.label].join('/'));
  const q=row.request;
  assert.equal(q.destination,'198.51.100.99');
  assert.equal(q.protocol,'tcp');
  assert.equal(q.port,row.tls?443:80);
  assert.equal(q.hostname,'shop.example.invalid');
  assert.equal(q.uri,'/shop/cart');
  assert.equal(q.method,row.key==='get'?'GET':row.key==='custom'?'QATEST':'POST');
  assert.ok(text.includes('destination /Common/'+q.destination+':'+q.port+' ip-protocol tcp '));
  assert.equal(methodsForInputs(base,text+' ',profile),null);
  assert.equal(methodsForInputs(base+'\n',text,profile),null);
  assert.equal(methodsForInputs(base,text,'asm'),null);
 }
 assert.equal(labels.size,all.length*profiles.length);
});

for(const [part,cases] of Object.entries(controls)){
 test(part+' corrections only match recorded refusals and retain service and transport',async()=>{
  const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8'));
  assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
  assert.equal(receipt.validationOnly,true);
  assert.equal(receipt.unchanged,true);
  assert.equal(receipt.deploymentEnabled,false);
  assert.equal(receipt.rollbackVerified,false);
  assert.equal(receipt.reports.length,2);
  for(const profile of profiles)for(const [i,{id,text}] of cases.entries()){
   const base=modeledBaseline(profile),row=methodsForInputs(base,text,profile);
   const [a,b]=receipt.reports.map(report=>report[i][1]);
   assert.equal(a,b,id);
   assert.ok(['ACCEPTED','MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(a),id);
   const refused=a!=='ACCEPTED',pair=methodsPair(text);
   assert.equal(Boolean(pair),refused,id);
   const correction=await serviceComparison(base,text,profile);
   assert.equal(Boolean(correction),refused,id);
   assert.equal(methodsPair(text+' '),null);
   if(!refused)continue;
   assert.equal(correction.advice,pair[0]);
   assert.equal(correction.text,pair[1]);
   assert.notEqual(correction.text,text);
   assert.equal(correction.deploymentEnabled,false);
   assert.equal(correction.eligible,false);
   assert.equal(correction.rollbackVerified,false);
   const fixed=methodsForInputs(base,correction.text,profile);
   assert.equal(fixed.group,row.group);
   assert.equal(fixed.waf,row.waf);
   assert.equal(fixed.tls,row.tls);
   assert.equal(fixed.fallback==='disable',row.fallback==='disable');
   if(row.waf&&row.fallback==='plain'){
    assert.equal(fixed.fallback,'guard');
    assert.match(correction.advice,/unconditional fallback/);
    if(row.key==='first')assert.equal(fixed.key,'first');
    if(!['proxy','response','empty','missing-values','wrong-field','bad-operator'].includes(row.key))
     assert.equal(fixed.condition,row.condition);
   }
   assert.equal(methodsPair(fixed.text),null);
   assert.equal(await serviceComparison(base+' ',text,profile),null);
   assert.equal(await serviceComparison(base,text.replaceAll('method91_', 'custom91_'),profile),null);
  }
 });
}
