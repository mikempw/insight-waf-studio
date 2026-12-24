import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {buildTriple} from '../public/rc91-triple-builder.mjs';

await prepareFull();
const fixtures=tripleCases([0,1,2,3,4,5,6].flatMap(i=>selectCases('rc88-full-asm-'+i)));
const profiles=['asm,ltm','apm,ltm'];
const digest=s=>createHash('sha256').update(s).digest('hex');

test('each fixed three-family draft has exactly the catalog bytes on both modeled profiles',()=>{
 assert.equal(fixtures.length,108);
 assert.equal(buildTriple().key,'asm+pem+net');
 const seen=new Set();
 for(const profile of profiles)for(const {module,text,index,sha256} of fixtures){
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
 assert.equal(seen.size,216);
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
 for(let index=0;index<54;index++){
  const standard=buildTriple({index}),control=buildTriple({index,variant:'control'});
  const id=fixtures[2*index+1].module.split('-').at(-1);
  used.add(id);
  const [kind,why,tradeoff]=guidance[id],fix=control.correction;
  assert.ok(Object.isFrozen(fix));
  assert.equal(fix.kind,kind);
  assert.match(control.note,why);
  assert.match(fix.guidance,tradeoff);
  assert.doesNotMatch(fix.guidance,/\bpair\b/i);
  assert.equal(control.proposal.split(fix.before).length,2);
  assert.equal(control.proposal.replace(fix.before,fix.after),fix.proposal);
  assert.equal(fix.proposal,standard.proposal);
 }
 assert.deepEqual(used,new Set(Object.keys(guidance)));
});

test('unknown variants, families, input overrides and out-of-range indices cannot generate a draft',()=>{
 for(const options of [null,[],false,{index:-1},{index:54},{index:'0'},{index:null},{index:1.5},
  {index:Infinity},{profile:'asm,apm,ltm'},{profile:['asm,ltm']},{profile:'__proto__'},
  {variant:'other'},{variant:'constructor'},{variant:['standard']},{prefix:'myapp'},
  {families:['asm','apm','ltm']},{proposal:'override'},{baseline:'override'},{[Symbol('id')]:1}]){
  assert.throws(()=>buildTriple(options));
 }
});
