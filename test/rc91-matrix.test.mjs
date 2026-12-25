import {compareForecasts} from '../scripts/rc91-review-baseline.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {predict,parts,comparePart,readObservation} from '../scripts/rc91-matrix.mjs';
import {predictionRequest} from '../scripts/rc88-predict.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';

const plan=JSON.parse(readFileSync('test/rc91-forward-plan.json'));
const extra=JSON.parse(readFileSync('test/rc91-constraints-plan.json'));
const names=JSON.parse(readFileSync('test/rc91-prefix-plan.json'));
const transport=JSON.parse(readFileSync('test/rc91-transport-plan.json'));
const scopes=['pairs','controls','stacks','constraints','transport'];
test('typed MCP pair, service and transient checks accept no configuration parameters',()=>{
 const host='192.0.2.1';
 assert.ok(isInspection('transient91'));
 assert.ok(isInspection('full88'));
 assert.throws(()=>request88('transient-rc91 --apply'));
 for(const id of [...scopes,'transient']){
  const transient=id==='transient';
  const lines=(transient?request88('transient-rc91'):predictionRequest(true,id)).trimEnd().split('\n');
  const scope=transient?'transient-rc91':'full-rc88-'+id;
  const call=JSON.parse(lines.pop());
  const list=spawnSync(process.execPath,['test/ve-protocol.mjs','root',host,'/private/mock',scope+'@'+host],{
   input:lines.join('\n')+'\n',encoding:'utf8',timeout:10000
  });
  assert.equal(list.status,0);
  const {tools}=JSON.parse(list.stdout.trimEnd().split('\n').at(-1)).result;
  assert.equal(tools.length,1);
  assert.equal(tools[0].name,'bigip_lab_'+scope.replaceAll('-','_'));
  assert.deepEqual(tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false});
  assert.deepEqual(call.params,{name:tools[0].name,arguments:{}});
 }
});

test('new declarations are disjoint, finite, byte-bound and independently predicted before observation',async()=>{
 await prepareFull();
 const prior=new Set([0,1,2,3,4,5,6,'variants','followup'].flatMap(part=>
  selectCases('rc88-full-asm-'+part).map(r=>r.sha256)));
 const added=new Set();
 for(const part of scopes){
  const fixtures=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(fixtures,selectCases('rc88-full-apm-'+part));
  for(const row of fixtures){
   assert.equal(createHash('sha256').update(row.text).digest('hex'),row.sha256);
   assert.ok(!prior.has(row.sha256)&&!added.has(row.sha256));
   assert.doesNotMatch(row.text,/['\r\0@]|credential|password|secret|\b(?:vcmp|ilx)\b/i);
   added.add(row.sha256);
  }
 }
 assert.equal(added.size,520);
 assert.deepEqual([...plan.results,...extra.results,...names.results,...transport.results].map(r=>r.part),parts);
 const active=await predict(scopes);
 for(const [index,original] of plan.results.filter(r=>scopes.includes(r.part)).entries()){
  const changes=compareForecasts(original,active.results[index]);
  const passes=changes.filter(([i,p])=>active.results[index].rows[p].strict[i]==='P');
  if(original.part==='pairs'){
   assert.equal(passes.length,68);
   const filters=new Set([1,39,40,41,42,43,44,47]);
   assert.deepEqual(passes.filter(([i,p])=>p===1&&filters.has(i)),[...filters].map(i=>[i,1]));
   const categories=new Set([16,124,131,137,142,146,149]);
   assert.deepEqual(passes.filter(([i,p])=>p===1&&categories.has(i)),[...categories].map(i=>[i,1]));
  }
  else assert.deepEqual(passes,({stacks:[[4,1],[36,1]],constraints:[[8,1]]})[original.part]??[]);
  assert.equal(changes.length-passes.length,({controls:234,stacks:64})[original.part]??0);
 }
 // Keep the pre-observation predictions independent of the updated model.
 for(const [frozen,misses,unknown,conflicts] of [[extra,12,22,4],[transport,12,10,48]]){
  const before=frozen.results[0],after=active.results.find(r=>r.part===before.part);
  const live=await readObservation(before.part);
  const original=comparePart(before,live),fixed=comparePart(after,live);
  assert.equal(original.disagreements.length,misses);
  assert.equal(original.unknown.length,unknown);
  assert.equal(original.strictConflicts.length,conflicts);
  assert.deepEqual(fixed.disagreements,[]);
  assert.deepEqual(fixed.unknown,[]);
  assert.deepEqual(fixed.strictConflicts,[]);
  for(const set of [before,after])assert.equal(set.inputs,live.inputs);
 }
 for(const group of active.results)for(const row of group.rows){
  assert.match(row.forecast,/^[ARW]+$/);
  assert.equal(Object.hasOwn(row,'overrides'),false);
 }
});

test('comparison never hides warnings, unsupported results, false passes or missing rows',async()=>{
 const part=5,record=await readObservation(part);
 const prediction=plan.results.find(r=>r.part===part);
 const ok=comparePart(prediction,record);
 assert.deepEqual(ok.counts,{ACCEPTED:222,MCPD_REJECTED:122,APM_LOG_WARNING:8,SYNTAX_REJECTED:32,INPUT_REJECTED:4});
 assert.deepEqual(ok.disagreements,[]);
 assert.deepEqual(ok.unknown,[]);
 const patch=mutate=>{const r=structuredClone(record);mutate(r);return comparePart(prediction,r)};
 for(const edit of [r=>r.reports[1].pop(),r=>r.part=3,r=>r.inputs='other',r=>r.profiles.reverse(),r=>r.validationOnly=false,r=>r.deploymentEnabled=true]){
  assert.throws(()=>patch(edit));
 }
 assert.equal(patch(r=>r.reports[0][0][1]='INCONCLUSIVE').unknown.length,1);
 const index=record.reports[0].findIndex(r=>r[1]==='APM_LOG_WARNING');
 assert.equal(patch(r=>r.reports[0][index][1]='ACCEPTED').disagreements.length,1);
 const falsePass=structuredClone(prediction);
 falsePass.rows[0].strict='P'.repeat(prediction.rows[0].strict.length);
 assert.equal(comparePart(falsePass,record).disagreements.length,83);
});
