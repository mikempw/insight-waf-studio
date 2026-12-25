import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {editHealthPanel} from '../public/rc91-flow.mjs';
import {healthExamples} from '../public/rc91-health-examples.mjs';
import {healthDraft,healthForInputs,healthComparison} from '../public/rc91-health-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=healthExamples();
const hash=text=>createHash('sha256').update(text).digest('hex');

test('health examples bind each configured pool, separate member and node settings, and preserve the exact input',()=>{
 assert.equal(rows.length,91);
 assert.equal(new Set(rows.map(row=>row.id)).size,rows.length);
 assert.equal(new Set(rows.map(row=>row.text)).size,rows.length);
 for(const {id,text,group,label} of rows)for(const profile of profiles){
  const row=healthDraft(id,profile);
  assert.equal(row.text,text);
  assert.equal(row.label,label);
  assert.equal(row.deploymentEnabled,false);
  assert.deepEqual(row,healthForInputs(row.base,text,profile));
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.request)&&Object.isFrozen(row.definitions));
  assert.ok(row.advice&&!row.advice.includes('undefined'));
  const {source,destination,port}=row.request;
  assert.equal(source,'192.0.2.8');
  assert.ok(text.includes('destination /Common/'+destination+':'+port+' ip-protocol tcp'));
  const pool=text.split('\n').find(line=>line.startsWith('ltm pool '));
  if(id==='builtin-omit')assert.equal(row.rule,'Omitted');
  else assert.ok(pool.endsWith(' monitor '+row.rule+' }'));
  assert.equal(row.definitions.length,group==='builtin'?0:3);
  assert.equal(Boolean(row.member),id.includes('-member'));
  if(row.member)assert.ok(pool.includes('priority-group 10 monitor '+row.member+' } /Common/health91_b:'));
  assert.equal(Boolean(row.node),id.includes('-node'));
  if(row.node)assert.ok(text.includes('192.0.2.51 monitor '+row.node+' }'));
  if(id.endsWith('-member-min'))assert.ok(row.member.endsWith(' }'));
 }
 assert.throws(()=>healthDraft('builtin-standard','ltm'));
 assert.throws(()=>healthDraft('prototype',profiles[0]));
});

test('monitor controls do not carry a diagram or comparison to edited configurations and imported baselines',async()=>{
 for(const group of ['builtin','custom','chain']){
  const {text,base,profile}=healthDraft(group+'-missing',profiles[0]);
  for(const args of [[base,text+' ',profile],[base+'\n',text,profile],[base,text,profiles[1]],
   [base,text,null],[base,text,'ltm'],[base,text.replaceAll('health91','other'),profile]]){
   assert.equal(healthForInputs(...args),null);
   assert.equal(await healthComparison(...args),null);
  }
 }
});

test('each recorded refusal gets an exact paired comparison with no transfer to the original',async t=>{
 const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-health.json',import.meta.url)));
 assert.equal(record.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
 assert.equal(record.validationOnly,true);
 assert.equal(record.unchanged,true);
 assert.equal(record.deploymentEnabled,false);
 assert.equal(record.rollbackVerified,false);
 assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
 let offered=0;
 for(const [i,{id,text,repair}] of rows.entries()){
  const rejected=record.reports.every(report=>['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(report[i][1]));
  for(const profile of profiles){
   const {base}=healthDraft(id,profile);
   const comparison=await healthComparison(base,text,profile);
   assert.equal(!!comparison,rejected,id+' '+profile);
   if(!comparison)continue;
   const {group}=rows[i];
   const key=id.slice(group.length+1);
   const direct={bare:'any',conjunction:'any',either:'any',zero:'any',negative:'any',
    'missing-list':'any',excess:'every','member-missing':'member'};
   const target=direct[key]?group+'-'+direct[key]:repair;
   const j=rows.findIndex(other=>other.id===target);
   assert.ok(j>=0&&j!==i);
   assert.equal(comparison.text,rows[j].text);
   assert.ok(record.reports.every(report=>report[j][1]==='ACCEPTED'));
   assert.equal(comparison.sha256,hash(rows[j].text));
   assert.ok(Object.isFrozen(comparison));
   for(const key of ['eligible','deploymentEnabled','rollbackVerified'])assert.equal(comparison[key],false);
   offered++;
  }
 }
 assert.ok(offered>0);
 t.diagnostic(offered+' exact alternative checks across both modeled profiles');
});

test('the monitor undo comparison refuses a stale request, swapped inverse or different service',async()=>{
 const worker={TextEncoder,TextDecoder,atob,postMessage:value=>worker.value=structuredClone(value)};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
 const {commands}=editVectors().find(r=>r.id==='monitor-wrong');
 const base=serviceBaseline(commands),change=commands[4],undo=commands[5]+'\n';
 const run=async(flow,rollback=undo)=>{
  worker.value=null;
  await worker.onmessage({data:{base,change,mode:8,network:'',strict:true,target:'17.5.1.6\n'+rollback,flow}});
  assert.ok(worker.value&&!worker.value.error);
  return worker.value;
 };
 const original=await run();
 assert.equal(original.rollback_gate.verified,false);
 const request={source:'192.0.2.8',destination:'198.51.100.101',port:80,protocol:'tcp'};
 const trace=await run(JSON.stringify(request));
 assert.equal(trace.flow.before.health.monitors[0],'/Common/http');
 assert.equal(trace.flow.rollback.trace.health.monitors[0],'/Common/https');
 assert.equal(trace.flow.rollback.matches_modeled_path,false);
 const swapped=await run(JSON.stringify(request),undo.replace('/Common/https','/Common/http'));
 assert.equal(swapped.rollback_gate.verified,true);
 for(const [start,proposal,inverse,output] of [
  [base,change,undo,swapped],[base+'\n',change,undo,trace],[base,change+' ',undo,trace],
  [base,change,undo+' ',trace],[base,change,undo,await run(JSON.stringify({...request,source:'192.0.2.7'}))]
 ]){
  assert.equal(await editHealthPanel(original,start,proposal,inverse,async raw=>{
   assert.deepEqual(JSON.parse(raw),request);
   return output;
  }),null);
 }
});
