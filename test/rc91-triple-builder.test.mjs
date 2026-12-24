import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {coverageCases} from './rc91-triple-coverage.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {templates} from '../public/rc91-pair-templates.mjs';
import {buildTriple,tripleOptions} from '../public/rc91-triple-builder.mjs';

await prepareFull();
const catalog=[0,1,2,3,4,5,6].flatMap(i=>selectCases('rc88-full-asm-'+i));
const fixtures=[...tripleCases(catalog),...coverageCases(catalog)];
const profiles=['asm,ltm','apm,ltm'];
const digest=s=>createHash('sha256').update(s).digest('hex');

test('each fixed three-family draft has exactly the catalog bytes on both modeled profiles',()=>{
 assert.equal(fixtures.length,1632);
 assert.equal(buildTriple().key,'asm+pem+net');
 const seen=new Set();
 for(const profile of profiles)for(const [index,{module,text,sha256}] of fixtures.entries()){
  const variant=index%2?'control':'standard';
  const draft=buildTriple({index:Math.floor(index/2),profile,variant});
  assert.equal(draft.key,module.split('/')[0]);
  assert.equal(draft.variant,variant);
  assert.equal(draft.profile,profile);
  assert.equal(draft.baseline,modeledBaseline(profile));
  assert.equal(draft.proposal,text);
  assert.equal(digest(draft.proposal),sha256);
  assert.ok(Object.isFrozen(draft));
  assert.ok(!Object.hasOwn(draft,'verdict')&&!Object.hasOwn(draft,'status'));
  for(const field of ['rollbackVerified','nativeVerified','deploymentEnabled'])assert.equal(draft[field],false);
  if(variant==='standard'){
   assert.equal(draft.note,'');
   assert.equal(draft.correction,null);
  }
  seen.add(digest(draft.baseline)+'/'+sha256);
 }
 assert.equal(seen.size,3264);
});

test('each variation explains the actual change and distinguishes a repair from an alternate service',()=>{
 const guidance={
  1052:['example',/LDAP/,/omits LDAP/],
  1061:['example',/missing DNS pool/,/without a Wide IP/],
  1085:['repair',/missing pool/,/backend members/],
  1087:['repair',/4095/,/301/],
  1089:['repair',/missing parent/,/clientssl/],
  1091:['example',/missing iRule/,/without that listener/],
  1094:['example',/missing device/,/empty group/],
  1100:['example',/without a destination/,/omits the global export/],
  1104:['example',/missing source address list/,/allows TCP from more sources/],
  1109:['repair',/empty block/,/plain member/],
  1120:['repair',/display name/,/display name to qa/]
 };
 const used=new Set();
 let extra=0;
 for(let index=0;index<816;index++){
  const standard=buildTriple({index}),control=buildTriple({index,variant:'control'});
  const fix=control.correction;
  assert.ok(Object.isFrozen(fix));
  const fault=fixtures[2*index+1].module.split('/control-')[1];
  if(fault==='missing-tls'){
   extra++;
   assert.equal(fix.kind,'remove');
   assert.equal(fix.before,templates[1089]);
   assert.equal(fix.after,'');
   assert.equal(control.proposal,standard.proposal+fix.before);
   assert.match(control.note,/extra TLS profile outside the three selected families/);
   assert.match(fix.guidance,/three selected declarations stay unchanged/);
   assert.ok(!control.key.split('+').includes('tls'));
  }else{
   const id=Object.keys(guidance).find(id=>templates[id]===fix.before);
   used.add(id);
   if(index<54)assert.equal(id,fault.split('-').at(-1));
   else assert.ok(control.key.split('+').includes(fault));
   const [kind,why,tradeoff]=guidance[id];
   assert.equal(fix.kind,kind);
   assert.match(control.note,why);
   assert.match(fix.guidance,tradeoff);
  }
  assert.doesNotMatch(fix.guidance,/\bpair\b/i);
  assert.equal(control.proposal.split(fix.before).length,2);
  assert.equal(control.proposal.replace(fix.before,fix.after),fix.proposal);
  assert.equal(fix.proposal,standard.proposal);
 }
 assert.deepEqual(used,new Set(Object.keys(guidance)));
 assert.equal(extra,35);
});

test('filters narrow the same 816 choices in any order and keep the original option indices',()=>{
 const choices=tripleOptions(),families=new Set();
 assert.equal(choices.length,816);
 assert.equal(new Set(choices.map(r=>r.title)).size,816);
 for(const option of choices){
  const group=buildTriple({index:option.index}).key.split('+');
  for(const key of group)families.add(key);
  assert.deepEqual(tripleOptions(group),[option]);
  assert.deepEqual(tripleOptions(group.toReversed()),[option]);
 }
 assert.equal(families.size,18);
 for(const a of families){
  assert.equal(tripleOptions([a]).length,136);
  for(const b of families)if(a!==b){
   const matches=tripleOptions([a,b]);
   assert.equal(matches.length,16);
   assert.ok(matches.every(({index})=>[a,b].every(k=>buildTriple({index}).key.split('+').includes(k))));
  }
 }
 assert.deepEqual(tripleOptions(['ltm','apm','asm']),[choices[37]]);
 for(const filters of [null,'asm',{},['all'],['other'],['asm','asm'],['ltm','apm','asm','gtm'],Array(1)]){
  assert.throws(()=>tripleOptions(filters));
 }
});

test('unknown variants, families, input overrides and out-of-range indices cannot generate a draft',()=>{
 for(const options of [null,[],false,new Date(0),Object.create({index:99}),{get index(){return 1}},
  {index:-1},{index:816},{index:'0'},{index:null},{index:1.5},
  {index:Infinity},{profile:'asm,apm,ltm'},{profile:['asm,ltm']},{profile:'__proto__'},
  {variant:'other'},{variant:'constructor'},{variant:['standard']},{prefix:'myapp'},
  {families:['asm','apm','ltm']},{proposal:'override'},{baseline:'override'},{[Symbol('id')]:1}]){
  assert.throws(()=>buildTriple(options));
 }
});
