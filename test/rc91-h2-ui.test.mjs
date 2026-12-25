import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import * as catalog from '../public/rc91-h2-examples.mjs';
import * as router from '../public/rc91-h2router-examples.mjs';
import {h2Draft,h2ForInputs} from '../public/rc91-h2-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';

const profiles=['asm,ltm','apm,ltm'];
const hash=text=>createHash('sha256').update(text).digest('hex');
const suites={h2:catalog.h2Examples(),h2router:router.h2routerExamples()};
const rows=Object.values(suites).flat();

test('HTTP walkthrough retains declared contexts, TLS parents and explicit switches only',()=>{
 assert.equal(rows.length,178);
 for(const key of ['id','text'])assert.equal(new Set(rows.map(row=>row[key])).size,rows.length);
 for(const {id,group,text} of rows)for(const profile of profiles){
  const row=h2Draft(id,profile);
  assert.deepEqual(h2ForInputs(row.base,text,profile),row);
  const {request,stack}=row;
  const {entries,definitions,transport,mrf,sni}=stack;
  assert.ok([row,request,stack,entries,...entries,definitions,...definitions].every(Object.isFrozen));
  assert.equal(row.deploymentEnabled,false);
  const vip=text.split('\n').find(line=>line.startsWith('ltm virtual '));
  assert.ok(vip.includes('destination /Common/'+request.destination+':'+request.port+' ip-protocol '+transport));
  const attachments=entries.map(e=>e.path+' { '+(e.context?'context '+e.context+' ':'')+'}');
  const tail=(mrf?' http-mrf-routing '+mrf:'')+(sni?' serverssl-use-sni '+sni:'');
  assert.ok(vip.includes(' profiles { '+attachments.join(' ')+' }'+tail+' source-address-translation '),id);
  const client=entries.find(e=>['/Common/h2lab_client','/Common/h2r_client','/Common/clientssl'].includes(e.path));
  const server=entries.find(e=>e.path==='/Common/serverssl');
  assert.equal(!!client,['terminating','bridge'].includes(group),id);
  assert.equal(!!server,['bridge','origin'].includes(group),id);
  const reconstructed=definitions.map(({kind,path,parent,renegotiation})=>'ltm profile '+kind+' '+path+
   ' { defaults-from '+parent+(renegotiation?' renegotiation '+renegotiation:'')+' }');
  assert.deepEqual(reconstructed,text.split('\n').filter(line=>line.startsWith('ltm profile ')),id);
  if(id.endsWith('-parent')){
   assert.equal(definitions[0].renegotiation,'disabled');
   assert.equal(definitions[1].parent,definitions[0].path);
   assert.equal(definitions[1].renegotiation,undefined);
  }
 }
});

test('a changed listener or profile cannot retain the diagram or exact lab alternative',async()=>{
 for(const profile of profiles)for(const id of ['clear-nohttp','bridge-parentenabled','origin-reuse','bridge-routercustomboth']){
  const {base,text}=h2Draft(id,profile);
  for(const args of [[base+' ',text,profile],[base,text+' ',profile],[base,text,null],
   [base,text,profiles.find(p=>p!==profile)],[base,text.replace('198.51.100.185','198.51.100.188'),profile],
   [base,text.replace(/h2(?:lab|r)_/g,'site_'),profile],[base,text.replace('/Common/http2 ','/Common/other-http2 '),profile]]){
   assert.equal(h2ForInputs(...args),null);
   assert.equal(await serviceComparison(...args),null);
  }
  if(id==='clear-nohttp'){
   // Moving this attachment creates a different fixed example.
   const other=text.replace('context clientside','context serverside');
   assert.deepEqual(h2ForInputs(base,other,profile),h2Draft('clear-back',profile));
  }
 }
 assert.throws(()=>h2Draft('clear-other','asm,ltm'));
 assert.throws(()=>h2Draft('clear-standard','ltm'));
});

test('only rejected examples can offer a replacement, including suffixes after the router prefix',()=>{
 const refused=[],accepted=new Set();
 for(const [name,cases] of Object.entries(suites)){
  const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-'+name+'.json',import.meta.url)));
  const suggest=name==='h2'?catalog.h2Pair:router.h2routerPair;
  for(const [index,row] of cases.entries()){
   const pair=suggest(row.text);
   if(record.reports.every(report=>report[index][1]==='ACCEPTED')){
    accepted.add(row.text);
    assert.equal(pair,null,row.id);
   }else{
    assert.ok(pair&&pair[0]&&pair[1]!==row.text,row.id);
    refused.push(pair[1]);
    if(['-mrf','-mrfboth','-mrfserver','-mrfreuse'].some(s=>row.id.endsWith(s))){
     assert.match(pair[1],/\/Common\/httprouter \{ context all \}/);
    }
   }
  }
 }
 assert.equal(accepted.size,48);
 assert.equal(refused.length,130);
 for(const text of refused)assert.ok(accepted.has(text));
});

test('recorded HTTP profile refusals compare only to a separate accepted declaration',async t=>{
 const results=new Map();
 for(const [name,cases] of Object.entries(suites)){
  const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-'+name+'.json',import.meta.url)));
  assert.equal(record.inputs,hash(JSON.stringify(cases.map(row=>hash(row.text)))));
  assert.equal(record.validationOnly,true);
  assert.equal(record.unchanged,true);
  assert.equal(record.rollbackVerified,false);
  assert.equal(record.deploymentEnabled,false);
  assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
  for(const report of record.reports){
   assert.equal(report.filter(r=>r[1]==='ACCEPTED').length,name==='h2'?28:20);
   assert.equal(report.filter(r=>r[1]==='MCPD_REJECTED').length,name==='h2'?66:44);
  }
  for(const [i,{id,text}] of cases.entries()){
   const outcomes=record.reports.map(report=>report[i][1]);
   results.set(text,outcomes);
   if(name==='h2')for(const outcome of outcomes){
    assert.equal(outcome==='SYNTAX_REJECTED',text.includes(' http-mrf-routing '),id);
    if(id==='terminating-standard')assert.equal(outcome,'ACCEPTED');
   }
  }
 }
 let offered=0;
 for(const {id,text} of rows){
  const refused=results.get(text).every(r=>['SYNTAX_REJECTED','INPUT_REJECTED','MCPD_REJECTED'].includes(r));
  for(const profile of profiles){
   const {base}=h2Draft(id,profile);
   const comparison=await serviceComparison(base,text,profile);
   assert.equal(Boolean(comparison),refused,id);
   if(!comparison)continue;
   assert.notEqual(comparison.text,text);
   assert.deepEqual(results.get(comparison.text),['ACCEPTED','ACCEPTED'],id);
   assert.equal(hash(comparison.text),comparison.sha256);
   assert.ok(comparison.advice&&!comparison.advice.includes('undefined'));
   const pair=id.includes('-router')?router.h2routerPair:catalog.h2Pair;
   assert.deepEqual(pair(text),[comparison.advice,comparison.text]);
   for(const key of ['eligible','rollbackVerified','deploymentEnabled'])assert.equal(comparison[key],false);
   offered++;
  }
 }
 assert.equal(offered,260);
 t.diagnostic(offered+' paired comparisons across both profiles');
});
