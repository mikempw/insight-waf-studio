import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {sourcemaskExamples} from '../public/rc91-sourcemask-examples.mjs';
import {sourcemoreExamples} from '../public/rc91-sourcemore-examples.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {maskOptions,sourceMaskForInputs,sourceMaskDraft,groupResult,checkedGroup,sourceMaskPair} from '../public/rc91-sourcemask-builder.mjs';
import {persistenceForText} from '../public/rc91-persistence-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'],rows=sourcemaskExamples();
const hash=text=>createHash('sha256').update(text).digest('hex');

test('source masks and the existing attachment examples cannot borrow each other’s presets',()=>{
 assert.equal(rows.length,88);
 assert.deepEqual(rows,[...maskOptions('http'),...maskOptions('tcp')]);
 assert.deepEqual(maskOptions('https'),[]);
 assert.equal(new Set(rows.map(row=>row.text)).size,rows.length);
 for(const profile of profiles)for(const {id,text,group} of rows){
  const base=modeledBaseline(profile),draft=sourceMaskForInputs(base,text,profile);
  assert.deepEqual(draft,sourceMaskDraft(id,profile));
  assert.equal(draft.id,id);
  assert.ok(Object.isFrozen(draft)&&Object.isFrozen(draft.request));
  assert.equal(draft.deploymentEnabled,false);
  assert.equal(persistenceForText(text),null);
  assert.equal(draft.request.source,'203.0.113.11');
  assert.equal(draft.second,'203.0.113.91');
  assert.equal(draft.request.hostname,group==='http'?'shop.example.invalid':'');
  assert.ok(text.includes('destination /Common/'+draft.request.destination+':'+draft.request.port+' ip-protocol tcp '));
  assert.equal(sourceMaskForInputs(base+' ',text,profile),null);
  assert.equal(sourceMaskForInputs(base,text+' ',profile),null);
  assert.equal(sourceMaskForInputs(base,text,profiles.find(p=>p!==profile)),null);
 }
});

const name='/Common/example',a='203.0.113.11',b='203.0.113.91';
const trace={virtual:'/Common/service',default_persistence:name,persistence:[name],fallback_persistence:null,
 source_group:{status:'GROUPED',role:'PRIMARY',profile:name,mask:'255.255.255.0',prefix:24,
  timeout:180,network:'203.0.113.0',reason:'Configured grouping only.',
  persistence_verified:false,native_verified:false,traffic_verified:false}};
const patch=fields=>({...trace,source_group:{...trace.source_group,...fields}});
test('only comparable IPv4 keys on the same listener and profile can match',()=>{
 assert.equal(groupResult(trace,a,trace,b).match,true);
 assert.equal(groupResult(trace,a,patch({network:'203.0.114.0'}),'203.0.114.11').match,false);
 const host=source=>patch({prefix:32,mask:'255.255.255.255',network:source});
 assert.equal(groupResult(host(a),a,host(b),b).match,false);
 const backup={...patch({role:'FALLBACK'}),default_persistence:'/Common/cookie',persistence:['/Common/cookie'],fallback_persistence:name};
 assert.equal(groupResult(backup,a,backup,b).match,true);
 const unknown=patch({status:'UNRESOLVED',role:null,profile:null,mask:null,prefix:null,network:null,timeout:null});
 for(const second of [undefined,{},backup,unknown,host(b),{...trace,virtual:'/Common/other'},patch({timeout:1})])
  assert.equal(groupResult(trace,a,second,b).match,null);
 assert.equal(groupResult({},a,{},b),null);
});

test('reject invented records, network mismatches and malformed flags',()=>{
 for(const fields of [
  {role:'FALLBACK'},{profile:'/Common/other'},{status:'UNRESOLVED'},{role:'DEFAULT'},
  {timeout:0},{timeout:4294967296},{prefix:23},{prefix:0},{mask:'255.0.255.0'},
  {network:'203.0.114.0'},{network:a},{traffic_verified:true},{native_verified:true},
  {persistence_verified:true},{persistence_verified:undefined}
 ])assert.throws(()=>checkedGroup(patch(fields),a));
 assert.throws(()=>checkedGroup({...trace,persistence:[]},a));
 assert.throws(()=>checkedGroup({...trace,default_persistence:null},a));
 assert.throws(()=>checkedGroup({...trace,fallback_persistence:name},a));
 assert.throws(()=>checkedGroup(trace,'203.0.113.256'));
 assert.throws(()=>checkedGroup(trace,'2001:db8::1'));
});

test('two independent local traces also handle a custom source profile attached as a cookie fallback',async()=>{
 const {inspect}=editInspector(false,'merge');
 const row=sourcemoreExamples().find(example=>example.id==='http-more-cookie');
 for(const profile of profiles){
  const base=modeledBaseline(profile);
  assert.equal(sourceMaskForInputs(base,row.text,profile),null);
  const trace=async source=>{
   const request={source,destination:'198.51.100.101',port:80,protocol:'tcp'};
   const report=await inspect(base,row.text,undefined,JSON.stringify(request));
   assert.ok(report.flow.review);
   assert.equal(report.flow.request.source,source);
   return report.flow.after;
  };
  const first=await trace(a);
  const pair=groupResult(first,a,await trace(b),b);
  assert.equal(pair.left.role,'FALLBACK');
  assert.equal(pair.right.role,'FALLBACK');
  assert.equal(pair.match,false);
  const neighbor='203.0.113.12';
  assert.equal(groupResult(first,a,await trace(neighbor),neighbor).match,true);
 }
});

test('all 40 paired refusals have tested same-service alternatives while accepted masks stay unchanged',async()=>{
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-sourcemask.json','utf8'));
 assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled&&!receipt.rollbackVerified);
 for(const report of receipt.reports)assert.equal(report.filter(row=>row[1]==='ACCEPTED').length,48);
 for(const [i,{text,group,id}] of rows.entries()){
  const [left,right]=receipt.reports.map(report=>report[i][1]);
  assert.equal(left,right,id);
  const proposal=sourceMaskPair(text);
  assert.equal(Boolean(proposal),left!=='ACCEPTED',id);
  assert.equal(sourceMaskPair(text+' '),null);
  for(const profile of profiles){
   const base=modeledBaseline(profile);
   const comparison=await serviceComparison(base,text,profile);
   assert.equal(await serviceComparison(base+' ',text,profile),null);
   assert.equal(await serviceComparison(base,text+' ',profile),null);
   if(left==='ACCEPTED'){assert.equal(comparison,null,id);continue}
   assert.ok(['INPUT_REJECTED','MCPD_REJECTED','SYNTAX_REJECTED'].includes(left),id);
   assert.ok(comparison,id);
   assert.equal(comparison.sha256,hash(comparison.text));
   assert.ok(!comparison.deploymentEnabled&&!comparison.rollbackVerified&&!comparison.eligible);
   assert.ok(comparison.advice);
   const fixed=sourceMaskForInputs(base,comparison.text,profile);
   assert.equal(fixed.group,group);
   assert.deepEqual(proposal,[comparison.advice,comparison.text]);
   assert.equal(fixed.id,group+'-subnet');
   for(const report of receipt.reports)assert.equal(report[rows.findIndex(row=>row.id===fixed.id)][1],'ACCEPTED');
  }
 }
});
