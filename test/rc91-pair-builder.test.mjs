import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {combinations} from './rc91-combinations.mjs';
import {pairTemplates} from '../scripts/rc91-pair-builder.mjs';
import {buildPair} from '../public/rc91-pair-builder.mjs';
import {pairs,templates} from '../public/rc91-pair-templates.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
test('the offline builder reconstructs every pinned pair and control in either selection order',async()=>{
 await prepareFull();
 const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
 assert.equal(await pairTemplates(),readFileSync('public/rc91-pair-templates.mjs','utf8').replaceAll('\r\n','\n'));
 assert.equal(Object.keys(templates).length,29);
 const unique=new Set(),families=new Set();
 let extra=0;
 for(const variant of ['pairs','controls']){
  for(const {module,text,sha256} of combinations(catalog,variant)){
   const [first,second,third]=module.split('+');
   families.add(first);families.add(second);
   const example=buildPair({first,second,variant});
   assert.equal(example.proposal,text);
   assert.equal(hash(example.proposal),sha256);
   assert.ok(Object.isFrozen(example));
   assert.equal(example.customized,false);
   assert.deepEqual(example,buildPair({first:second,second:first,variant}));
   assert.equal(Boolean(example.note),variant==='controls');
   assert.equal(example.note.includes('third declaration'),!!third);
   if(third)extra++;
   assert.doesNotMatch(example.proposal,/password|credential|secret|@|\bvcmp\b/i);
   for(const property of ['nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(example[property],false);
   unique.add(sha256);
  }
 }
 assert.equal(unique.size,306);
 assert.equal(families.size,18);
 assert.equal(extra,21);
});

test('renaming covers every generated /Common reference without changing defaults, unrelated labels or singleton settings',()=>{
 for(const [key] of pairs){
  const [first,second]=key.split('+');
  for(const variant of ['pairs','controls']){
   const before=buildPair({first,second,variant});
   const after=buildPair({first,second,variant,profile:'apm,ltm',prefix:'shop-West_9'});
   assert.equal(after.proposal,before.proposal.replaceAll('/Common/rc91_','/Common/shop-West_9_'));
   assert.equal(after.customized,before.renamable);
   assert.equal(after.baseline,modeledBaseline('apm,ltm'));
   assert.equal(before.baseline,modeledBaseline('asm,ltm'));
   assert.equal(after.nativeVerified,false);
  }
 }
 const fixed=buildPair({first:'auth',second:'sslo',prefix:'custom'});
 assert.equal(fixed.renamable,false);
 assert.equal(fixed.customized,false);
});

test('unknown families, duplicated choices, partial profiles and malformed prefixes fail before generation',()=>{
 const options={first:'ltm',second:'afm'};
 for(const patch of [{first:'afm'},{first:'ltm+asm'},{second:'toString'},{second:'__proto__'},
  {first:['ltm']},{variant:'other'},{variant:null},{profile:'asm'},{profile:'__proto__'},
  {profile:'ltm,asm'},{profile:['asm,ltm']}])assert.throws(()=>buildPair({...options,...patch}));
 for(const prefix of [null,0,'','1bad','a/b','bad\n','x;','@','a'.repeat(41),'../etc','${name}']){
  assert.throws(()=>buildPair({...options,prefix}));
 }
});

test('all 612 profile and proposal inputs reach the packaged strict worker byte-for-byte',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 let count=0;
 for(const [key] of pairs){
  const [first,second]=key.split('+');
  for(const profile of ['asm,ltm','apm,ltm'])for(const variant of ['pairs','controls']){
   const {baseline:base,proposal:change}=buildPair({first,second,profile,variant});
   ctx.result=null;
   await ctx.onmessage({data:{mode:1,strict:true,network:'',target:'17.5.1.6',base,change}});
   const t=ctx.result;
   assert.ok(['PASS','FAIL','REVIEW'].includes(t.status));
   assert.equal(t.mode,'merge');
   assert.equal(t.native_verified,false);
   assert.equal(t.change_report.sha256.proposal,hash(change));
   assert.equal(t.change_report.sha256.baseline,hash(base));
   count++;
  }
 }
 assert.equal(count,612);
});
