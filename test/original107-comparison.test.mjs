import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {original107Rows,parseOriginal107} from './original107-diagnostic.mjs';
import {compareOriginal107} from './original107-comparison.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');
const first=sha('boot-1'),second=sha('boot-2');
const changes=['raw','sslKeys'];
function full(boot=first,changed=[]){
 const rows=parseOriginal107(original107Rows.map(k=>sha(k+(changed.includes(k)?'-new':''))+'\n').join(''));
 return {boot,rows};
}
const raw=({boot,rows})=>({boot,running:rows.raw});
const complete=(boot,changed)=>[full(boot,changed),full(boot,changed)];
const prior=complete(first,[]),later=complete(second,changes);
const stable={stability:'STABLE',startup:'STABLE',startupRows:[]};

test('complete captures agree on the same configuration across different boots',()=>{
 const result=compareOriginal107(prior,complete(second,[]));
 assert.deepEqual(result,{classification:'SAME',changedRows:[],before:stable,after:stable});
 assert.equal(JSON.stringify(result).match(/[a-f0-9]{64}/g),null);
});

test('raw and complete captures may be paired in either order on the same boot',()=>{
 const pair=series=>[series,[raw(series[0]),series[1]],[series[0],raw(series[1])]];
 for(const a of pair(prior))for(const b of pair(later)){
  const result=compareOriginal107(a,b);
  assert.deepEqual(result,{classification:'PROTECTED_FIELDS_ONLY',changedRows:changes,before:stable,after:stable});
  assert.doesNotMatch(JSON.stringify(result),/[a-f0-9]{64}|approv|authoriz|rollback|deploy/i);
 }
});

test('a changed startup sample remains visible after two later samples agree',()=>{
 const early=full(second,['media','dns']);
 const result=compareOriginal107([raw(prior[0]),prior[1]],[early,...later]);
 assert.equal(result.classification,'PROTECTED_FIELDS_ONLY');
 assert.deepEqual(result.changedRows,changes);
 assert.deepEqual(result.after,{stability:'STABLE',startup:'UNSTABLE',startupRows:['raw','sslKeys','media','dns']});
 const partial=compareOriginal107(prior,[raw(early),later[0],raw(later[1])]);
 assert.equal(partial.classification,'PROTECTED_FIELDS_ONLY');
 assert.deepEqual(partial.after.startupRows,['raw']);
 assert.equal(partial.after.startup,'UNSTABLE');
});

test('any additional or contradictory difference prevents a protected-only classification',()=>{
 for(const key of original107Rows.filter(key=>!changes.includes(key))){
  const result=compareOriginal107(prior,complete(second,[...changes,key]));
  assert.equal(result.classification,'UNRELATED_OR_UNCERTAIN_DRIFT');
  assert.ok(result.changedRows.includes(key));
 }
 for(const fields of [['raw'],['sslKeys'],['rest'],['raw','sslMasked','updateCounters']])
  assert.equal(compareOriginal107(prior,complete(second,fields)).classification,'UNRELATED_OR_UNCERTAIN_DRIFT');
 for(const [field,source] of [['sslMasked','raw'],['sslKeyMetadata','sslKeys']]){
  const a=structuredClone(prior),b=structuredClone(later);
  for(const sample of [...a,...b])sample.rows[field]=prior[0].rows[source];
  assert.equal(compareOriginal107(a,b).classification,'UNRELATED_OR_UNCERTAIN_DRIFT');
 }
});

test('one read, repeated object references and raw-only pairs cannot prove a stable baseline',()=>{
 for(const series of [[prior[0]],[raw(prior[0])],[prior[0],prior[0]],[prior[0],{...prior[0]}],
  [raw(prior[0]),raw(prior[1])],[...prior,raw(prior[0]),raw(prior[1])]]){
  for(const [a,b] of [[series,later],[later,series]]){
   const result=compareOriginal107(a,b);
   assert.equal(result.classification,'INSUFFICIENT');
   assert.deepEqual(result.changedRows,[]);
  }
 }
});

test('a reboot, changed running digest or incompatible readings in the final pair cannot be skipped',()=>{
 for(const unstable of [[prior[0],full(second)],[prior[0],raw(full(second))],
  [prior[0],full(first,['raw'])],[prior[0],full(first,['rest'])],
  [prior[0],raw(full(first,['raw']))],[...prior,full(first,changes)]]){
  const result=compareOriginal107(unstable,later);
  assert.equal(result.classification,'UNSTABLE');
  assert.equal(result.before.startup,'UNSTABLE');
  assert.equal(result.before.stability,'UNSTABLE');
  assert.deepEqual(result.changedRows,[]);
 }
});

test('reject malformed inputs without echoing content, invoking getters or exposing any digest',()=>{
 const hidden='untrusted private text';
 const bad=fn=>assert.throws(fn,error=>error.message==='ORIGINAL_107_COMPARISON');
 let reads=0;
 const accessor={get(){reads++;return hidden},enumerable:true};
 for(const series of [null,[],new Array(2),Array.from({length:9},()=>full()),
  [null],[{}],[{boot:first,running:hidden}],[{...prior[0],running:prior[0].rows.raw}],
  [{...prior[0],boot:first.toUpperCase()}],[{...prior[0],boot:first+'\n'}],[{...prior[0],extra:hidden}],
  [{boot:first,rows:{raw:prior[0].rows.raw}}],[{boot:first,rows:{...prior[0].rows,sslKeys:hidden}}],
  [{boot:first,rows:{...prior[0].rows,[Symbol()]:hidden}}],
  [{boot:first,rows:Object.defineProperty({...prior[0].rows},'raw',accessor)}],
  [Object.defineProperty({...prior[0]},'boot',accessor)],Object.defineProperty([...prior],0,accessor),
  Object.assign([...prior],{extra:hidden}),new Proxy([...prior],{get(){throw Error(hidden)}})]){
  bad(()=>compareOriginal107(series,later));
  bad(()=>compareOriginal107(prior,series));
 }
 assert.equal(reads,0);
 bad(()=>compareOriginal107(prior,later,hidden));
});
