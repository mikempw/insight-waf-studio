import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {healthExamples} from '../public/rc91-health-examples.mjs';
import {probesExamples} from '../public/rc91-probes-examples.mjs';
import {healthDraft,healthForInputs,healthPair,healthComparison} from '../public/rc91-health-builder.mjs';

const rows=probesExamples();
const profiles=['asm,ltm','apm,ltm'];
const sha=text=>createHash('sha256').update(text).digest('hex');
test('monitor settings never share an ID or declaration with pool rule examples',()=>{
 assert.equal(rows.length,108);
 const all=[...rows,...healthExamples()];
 for(const key of ['id','text'])assert.equal(new Set(all.map(r=>r[key])).size,all.length);
 assert.deepEqual([...new Set(rows.map(r=>r.group))],['http','https','tcp']);
 for(const {id,text,group} of rows)for(const profile of profiles){
  const draft=healthDraft(id,profile);
  assert.deepEqual(healthForInputs(draft.base,text,profile),draft);
  assert.ok(Object.isFrozen(draft.probe)&&Object.isFrozen(draft.probe.fields));
  assert.equal(draft.deploymentEnabled,false);
  assert.equal(draft.rule,'/Common/health91_probe');
  assert.equal(draft.probe.protocol,group.toUpperCase());
  assert.ok(draft.advice&&!draft.advice.includes('undefined'),id);
  assert.ok(!draft.advice.includes('accepted')&&!draft.advice.includes('rejected'),id);
  const {destination,port}=draft.request;
  assert.ok(text.includes('destination /Common/'+destination+':'+port+' ip-protocol tcp'));
  const {fields,parent}=draft.probe;
  assert.equal(Boolean(parent),id.startsWith(group+'-child'));
  if(parent)assert.ok(Object.isFrozen(parent));
  assert.equal(draft.probe.port,group==='https'?8443:8080);
  for(const [name,values] of [['probe',fields],['parent',parent]]){
   if(!values)continue;
   const body=Object.entries(values).flat().join(' ');
   assert.ok(text.includes('ltm monitor '+group+' /Common/health91_'+name+' { '+body+' }\n'),id+' '+name);
  }
 }
});

test('edited names, monitor fields and imported configurations lose all template bindings',async()=>{
 for(const group of ['http','https','tcp']){
  const {base,text,profile}=healthDraft(group+'-standard',profiles[0]);
  for(const input of [[base,text+' ',profile],[base+' ',text,profile],[base,text,null],[base,text,profiles[1]],
   [base,text.replaceAll('health91_probe','health91_another'),profile],[base,text.replace('interval 5 ','interval 005 '),profile]]){
   assert.equal(healthForInputs(...input),null);
   assert.equal(healthPair(...input),null);
   assert.equal(await healthComparison(...input),null);
  }
 }
});

test('only exact paired refusals and timing warnings offer the accepted same-protocol comparison',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-probes.json',import.meta.url)));
 assert.equal(record.inputs,sha(JSON.stringify(rows.map(r=>sha(r.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.equal(record.deploymentEnabled,false);
 assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
 let offered=0,warnings=0;
 for(const [i,{id,text,group}] of rows.entries()){
  const rejected=record.reports.every(r=>['SYNTAX_REJECTED','INPUT_REJECTED','MCPD_REJECTED'].includes(r[i][1]));
  const warned=record.reports.every(r=>r[i][1]==='MONITOR_WARNING');
  for(const profile of profiles){
   const {base}=healthDraft(id,profile);
   const fix=await healthComparison(base,text,profile);
   assert.equal(Boolean(fix),rejected||warned,id);
   if(!fix)continue;
   const j=rows.findIndex(r=>r.text===fix.text);
   assert.ok(j>=0&&i!==j,id);
   assert.equal(rows[j].group,group);
   const keys={'up-negative':'up-zero','delay-negative':'delay','bad-port':'port',transparent:'transparent-fixed',
    reverse:'reverse-pattern','reverse-delay':'reverse-pattern','child-interval':'child','child-timeout':'child'};
   const suffix=id.slice(group.length+1);
   assert.equal(rows[j].id,group+'-'+(keys[suffix]??'standard'));
   if(warned)warnings++;
   assert.ok(record.reports.every(r=>r[j][1]==='ACCEPTED'));
   assert.deepEqual(healthPair(base,text,profile),[fix.advice,fix.text]);
   assert.equal(fix.sha256,sha(fix.text));
   assert.ok(fix.advice&&!fix.advice.includes('undefined'));
   for(const key of ['deploymentEnabled','eligible','rollbackVerified'])assert.equal(fix[key],false);
   offered++;
  }
 }
 assert.equal(warnings,24);
 assert.equal(offered,72);
 t.diagnostic(offered+' monitor comparisons across both profiles');
});
