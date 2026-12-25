import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {healthExamples} from '../public/rc91-health-examples.mjs';
import {probesExamples} from '../public/rc91-probes-examples.mjs';
import {limitsExamples} from '../public/rc91-limits-examples.mjs';
import {ceilingsExamples} from '../public/rc91-ceilings-examples.mjs';
import {healthDraft,healthForInputs,healthPair,healthComparison} from '../public/rc91-health-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=limitsExamples();
const hash=text=>createHash('sha256').update(text).digest('hex');

test('connection handling examples retain exact values, omitted fields and separate action scopes',()=>{
 const all=[...healthExamples(),...probesExamples(),...rows];
 for(const key of ['id','text'])assert.equal(new Set(all.map(r=>r[key])).size,all.length);
 assert.equal(rows.length,97);
 assert.deepEqual([...new Set(rows.map(r=>r.group))],['queue','ramp','actions']);
 for(const {id,text} of rows)for(const profile of profiles){
  const row=healthDraft(id,profile);
  assert.deepEqual(healthForInputs(row.base,text,profile),row);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.limits)&&Object.isFrozen(row.limits.fields));
  assert.equal(row.deploymentEnabled,false);
  assert.equal(row.rule,'/Common/http');
  assert.ok(row.advice&&!row.advice.includes('undefined'));
  assert.ok(!/accepted|rejected|verified/i.test(row.advice));
  assert.equal(row.text,text);
  const {fields,memberLimit,immediate}=row.limits;
  const {destination,port}=row.request;
  const suffix=Object.entries(fields).flat().join(' ');
  assert.ok(text.includes('min-active-members 1 monitor '+row.rule+' '+suffix+' }\n'),id);
  assert.equal(memberLimit,id==='queue-none'?undefined:'20',id);
  assert.equal(text.split(' connection-limit 20 ').length,memberLimit?4:1,id);
  const assignment=immediate?' service-down-immediate-action '+immediate:'';
  assert.ok(text.includes('destination /Common/'+destination+':'+port+' ip-protocol tcp'+assignment+' pool /Common/health91_pool'),id);
  const pair=healthPair(row.base,text,profile);
  assert.equal(!!pair,!!row.repair,id);
  if(pair){
   assert.ok(pair[0]&&!pair[0].includes('undefined')&&pair[0].includes('→'),id);
   assert.ok(pair[1]!==text&&rows.some(r=>r.group===row.group&&r.text===pair[1]));
  }
 }
});

test('an edited declaration or baseline cannot retain the walkthrough or paired comparison',async()=>{
 for(const id of ['queue-bad','ramp-retry--1','actions-invalid-invalid']){
  const {base,text,profile}=healthDraft(id,profiles[0]);
  for(const input of [[base+' ',text,profile],[base,text+' ',profile],[base,text,profiles[1]],
   [base,text,null],[base,text.replace('connection-limit 20','connection-limit 21'),profile],
   [base,text.replaceAll('health91','another'),profile]]){
   assert.equal(healthForInputs(...input),null);
   assert.equal(healthPair(...input),null);
   assert.equal(await healthComparison(...input),null);
  }
 }
});

test('queue guidance agrees with both profiles for individual, combined and absent limits',()=>{
 const controls=ceilingsExamples();
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-ceilings.json',import.meta.url)));
 assert.equal(record.inputs,hash(JSON.stringify(controls.map(r=>hash(r.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
 assert.equal(controls.length,32);
 for(const [i,{id}] of controls.entries()){
  const missing=/^enabled-(none|zero|node-zero|listener|empty)$/.test(id);
  for(const report of record.reports){
   assert.equal(report[i][1],missing?'MCPD_REJECTED':'ACCEPTED',id);
   if(missing)assert.equal(report[i][2],'0107006b',id);
  }
 }
 const {advice}=healthDraft('queue-none',profiles[0]);
 assert.match(advice,/one positive member or node limit.*zero on a member of a capped node/);
 assert.match(advice,/virtual server limit alone was insufficient/);
});

test('each refusal has a corresponding accepted alternative in the verified pool inventory',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-limits.json',import.meta.url)));
 assert.equal(record.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.rollbackVerified,false);
 assert.equal(record.deploymentEnabled,false);
 assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
 assert.deepEqual(record.reports[0],record.reports[1]);
 let offered=0;
 for(const [i,{id,text}] of rows.entries()){
  const refused=record.reports.every(r=>['SYNTAX_REJECTED','INPUT_REJECTED','MCPD_REJECTED'].includes(r[i][1]));
  for(const profile of profiles){
   const {base}=healthDraft(id,profile);
   const comparison=await healthComparison(base,text,profile);
   assert.equal(Boolean(comparison),refused,id);
   if(!comparison)continue;
   const j=rows.findIndex(r=>r.text===comparison.text);
   assert.ok(j>=0&&i!==j,id);
   assert.equal(rows[j].group,rows[i].group);
   assert.ok(record.reports.every(r=>r[j][1]==='ACCEPTED'),id);
   const key=id.match(/^actions-invalid-(none|drop|reset|queue|zero)$/)?.[1];
   if(key)assert.equal(comparison.text,text.replace('service-down-action invalid','service-down-action reselect'));
   if(/^actions-\w+-(invalid|reselect)$/.test(id)){
    assert.equal(comparison.text,text.replace('service-down-action invalid','service-down-action reselect')
     .replace(/service-down-immediate-action (invalid|reselect)/,'service-down-immediate-action none'));
   }
   if(id==='queue-none'){
    assert.match(comparison.advice,/member or node/);
    assert.equal(comparison.text.replaceAll(' connection-limit 20',''),text);
   }
   assert.match(comparison.advice,/acceptance alone cannot verify rollback/);
   assert.equal(hash(rows[j].text),comparison.sha256);
   assert.deepEqual(healthPair(base,text,profile),[comparison.advice,comparison.text]);
   for(const key of ['eligible','rollbackVerified','deploymentEnabled'])assert.equal(comparison[key],false);
   offered++;
  }
 }
 assert.equal(offered,60);
 t.diagnostic(offered+' paired comparisons across two profiles');
});
