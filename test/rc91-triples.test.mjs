import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {combinations} from './rc91-combinations.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
await prepareFull();
const catalog=[0,1,2,3,4,5,6].flatMap(i=>selectCases('rc88-full-asm-'+i));
const rows=tripleCases(catalog);
const pairs=combinations(catalog,'pairs'),controls=combinations(catalog,'controls');
const edge=(a,b)=>[a,b].sort().join('+');

test('54 triples meet the lower bound and cover the entire original pair universe',()=>{
 assert.equal(rows.length,108);
 assert.equal(sha(JSON.stringify(rows)),'cc0ac65a20cb60f363d6bbdb5b10c8a61b8d4a01c80d9fd439a2a7150595c7d6');
 assert.equal(sha(JSON.stringify(rows.map(r=>r.sha256))),'83c237f4c16d138377ba49e59afd5b7e993be2296dbe584b6cd3a269950aa804');
 const expected=new Set(pairs.map(r=>edge(...r.module.split('+'))));
 const triples=new Set(),edges=new Map(),families=new Map();
 for(let i=0;i<rows.length;i+=2){
  const [label,stage]=rows[i].module.split('/');
  assert.equal(stage,'forward');
  const names=label.split('+');
  assert.equal(names.length,3);
  assert.equal(new Set(names).size,3);
  for(const family of names)families.set(family,(families.get(family)??0)+1);
  const [a,b,c]=names;
  for(const key of [edge(a,b),edge(a,c),edge(b,c)])edges.set(key,(edges.get(key)??0)+1);
  triples.add(names.sort().join('+'));
 }
 assert.equal(triples.size,54);
 assert.equal(families.size,18);
 assert.ok([...families.values()].every(n=>n===9));
 assert.equal(triples.size,Math.ceil(families.size*Math.ceil((families.size-1)/2)/3));
 assert.equal(edges.size,153);
 assert.deepEqual(new Set(edges.keys()),expected);
 const repeated=[...edges].filter(([,n])=>n===2);
 assert.equal(repeated.length,9);
 assert.equal(new Set(repeated.flatMap(([key])=>key.split('+'))).size,18);
});

test('each control replaces precisely one approved family and preserves the other two',()=>{
 // Check both IDs for each family against the independently pinned pairs.
 const families={
  ltm:[1123,1085],asm:[1078],apm:[1121,1052],afm:[1106,1104],gtm:[1059,1061],
  sslo:[1122],cgnat:[1110,1109],pem:[1113],avr:[1108,1100],irules:[1090,1091],
  tls:[1088,1089],net:[1086,1087],sys:[1096],cm:[1093,1094],auth:[1095],
  dos:[1115],fps:[1114],'url-db':[1119,1120]
 };
 const block=(name,adverse=false)=>catalog[families[name][Number(adverse)]].text.replaceAll('/Common/qa_','/Common/rc91_');
 for(const pair of pairs){
  const [first,second]=pair.module.split('+');
  assert.equal(sha(block(first)+block(second)),pair.sha256);
 }
 const tested=new Set();
 for(let i=0;i<rows.length;i+=2){
  const [forward,control]=rows.slice(i,i+2);
  const label=forward.module.split('/')[0],names=label.split('+');
  const [,group,family,id]=/^([^/]+)\/control-([a-z-]+)-(\d+)$/.exec(control.module);
  assert.equal(group,label);
  assert.ok(names.includes(family));
  assert.equal(Number(id),families[family][1]);
  const bad=block(family,true);
  assert.ok(controls.some(row=>row.text.includes(bad)&&!row.module.endsWith('+missing-tls')));
  assert.equal(sha(names.map(name=>block(name)).join('')),forward.sha256);
  assert.equal(sha(names.map(name=>block(name,name===family)).join('')),control.sha256);
  assert.equal(sha(forward.text.replace(block(family),bad)),control.sha256);
  assert.ok(!(family==='irules'&&names.includes('ltm')));
  tested.add(family);
 }
 assert.equal(tested.size,11);
});

test('fixtures are deterministic, bounded, isolated from existing receipts and reject catalog substitutions',()=>{
 const supplemental=['constraints','transport','variants','followup','stacks','remedies','state']
  .flatMap(part=>selectCases('rc88-full-asm-'+part));
 const old=new Set([...catalog,...pairs,...controls,...supplemental].map(row=>row.sha256));
 assert.deepEqual(rows,tripleCases(catalog));
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 for(const [i,row] of rows.entries()){
  assert.ok(Object.isFrozen(row));
  assert.deepEqual(Object.keys(row),['index','module','text','sha256']);
  assert.equal(row.index,i);
  assert.equal(row.sha256,sha(row.text));
  assert.ok(!old.has(row.sha256));
  assert.ok(row.text.length<2048&&row.text.endsWith('\n'));
  assert.ok(!/['"\r\0@]|password|credential|secret|admin-dn|\b(?:ilx|vcmp)\b/im.test(row.text));
  const stripped=row.text.replace('sys provision sslo { level nominal }\n','');
  assert.ok(!/\bprovision\b|^(?:create|modify|delete|save|load|run|submit)\b/m.test(stripped));
 }
 assert.throws(()=>tripleCases(catalog,{}));
 for(const id of [1123,1089,1052,1122,1090]){
  const changed=catalog.slice();
  changed[id]={...changed[id],text:changed[id].text+'\n'};
  assert.throws(()=>tripleCases(changed));
 }
});

test('both packaged engines process all fixed inputs with no native authority',async()=>{
 function worker(name){
  const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
  runInNewContext(readFileSync('public/'+name,'utf8'),ctx);
  return async data=>{
   ctx.result=null;
   await ctx.onmessage({data});
   return ctx.result;
  };
 }
 const strict=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');
 for(const profile of ['asm,ltm','apm,ltm']){
  const base=modeledBaseline(profile);
  for(const row of rows){
   const input={base,change:row.text,target:'17.5.1.6'};
   const tx=await strict({...input,strict:true,mode:1,network:''}),model=await predict(input);
   assert.equal(tx.mode,'merge');
   assert.equal(tx.native_verified,false);
   assert.equal(tx.change_report.sha256.proposal,row.sha256);
   assert.equal(model.proposal,row.sha256);
   assert.equal(model.baseline,sha(base));
   assert.equal(model.strict,tx.status);
   for(const field of ['nativeVerified','eligible','deploymentEnabled'])assert.equal(model[field],false);
   if(row.index%2===1){
    assert.equal(model.result.prediction,'REJECTION_RISK',row.module);
    assert.equal(tx.rollback_gate.verified,false);
   }else{
    assert.ok(['PASS','REVIEW'].includes(tx.status),row.module);
    assert.ok(['MODELED_PASS','ACCEPTANCE_POSSIBLE','UNKNOWN'].includes(model.result.prediction),row.module);
   }
  }
 }
});
