// Independent enumeration and byte checks only. An ordered catalog entry is
// neither an appliance result nor a statement about runtime interoperability.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {coverageCases,coverageParts} from './rc91-triple-coverage.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
await prepareFull();
const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
const first=tripleCases(catalog),added=coverageCases(catalog);
const key=names=>[...names].sort().join('+');
const names=row=>row.module.split('/')[0].split('+');
// The specification here is independent of familyCases() and its sweep.
const fixtures={
 ltm:[1123,1085],asm:[1078],apm:[1121,1052],afm:[1106,1104],gtm:[1059,1061],sslo:[1122],
 cgnat:[1110,1109],pem:[1113],avr:[1108,1100],irules:[1090,1091],tls:[1088,1089],net:[1086,1087],
 sys:[1096],cm:[1093,1094],auth:[1095],dos:[1115],fps:[1114],'url-db':[1119,1120]
};
const families=Object.keys(fixtures);
const block=(family,bad=false)=>catalog[fixtures[family][Number(bad)]].text.replaceAll('/Common/qa_','/Common/rc91_');

test('the additional 762 groups are the exact ordered complement of the original 54 unordered groups',()=>{
 const earlier=new Set(first.map(r=>key(names(r))));
 assert.equal(earlier.size,54);
 const expected=[];
 for(const [i,a] of families.entries())for(const [j,b] of families.entries())for(const [k,c] of families.entries()){
  if(i<j&&j<k&&!earlier.has(key([a,b,c])))expected.push([a,b,c]);
 }
 assert.equal(expected.length,762);
 assert.equal(added.length,1524);
 assert.deepEqual(added.filter((_,i)=>i%2===0).map(names),expected);
 assert.equal(hash(JSON.stringify(added)),'5b95807e28a20eba3f68b2db35e6d3892d7afa3cbc86797939cf9d2e7dc6716e');
 const unique=new Set(),usage=new Map(),edges=new Map();
 const count=(map,k)=>map.set(k,(map.get(k)??0)+1);
 for(const rows of [first,added])for(let i=0;i<rows.length;i+=2){
  const ref=rows[i],bad=rows[i+1],group=names(ref);
  assert.equal(group.length,3);
  assert.equal(new Set(group).size,3);
  assert.equal(ref.module,group.join('+')+'/forward');
  assert.deepEqual(names(bad),group);
  assert.match(bad.module,/\/control-/);
  assert.ok(!unique.has(key(group)));
  unique.add(key(group));
  for(const [index,a] of group.entries()){
   count(usage,a);
   for(const b of group.slice(index+1))count(edges,key([a,b]));
  }
 }
 assert.equal(unique.size,816);
 assert.deepEqual(new Set(usage.keys()),new Set(families));
 assert.ok([...usage.values()].every(n=>n===136));
 assert.equal(edges.size,153);
 assert.ok([...edges.values()].every(n=>n===16));
});

test('controls use exactly the first noncolliding fault, or one missing TLS parent when none exists',()=>{
 const counts={};
 for(let i=0;i<added.length;i+=2){
  const ref=added[i],bad=added[i+1],group=names(ref);
  assert.equal(ref.text,group.map(f=>block(f)).join(''));
  const selected=group.find(f=>fixtures[f].length===2&&!(f==='irules'&&group.includes('ltm')));
  const fault=selected??'missing-tls';
  assert.equal(bad.module,group.join('+')+'/control-'+fault);
  counts[fault]=(counts[fault]??0)+1;
  if(selected){
   assert.equal(bad.text,ref.text.replace(block(selected),block(selected,true)));
   assert.equal(bad.text,group.map(f=>block(f,f===selected)).join(''));
  }else{
   assert.ok(group.every(f=>fixtures[f].length===1));
   assert.equal(bad.text,ref.text+block('tls',true));
  }
 }
 assert.deepEqual(counts,{ltm:127,apm:112,afm:98,gtm:85,cgnat:73,'missing-tls':35,avr:62,
  irules:52,tls:43,net:32,cm:24,'url-db':19});
});

test('both profile catalogs preserve the paired boundaries, exact indices and bytes across six slices',()=>{
 assert.deepEqual(coverageParts,['cover1','cover2','cover3','cover4','cover5','cover6']);
 for(const profile of ['asm','apm']){
  const complete=[];
  for(const [i,part] of coverageParts.entries()){
   const batch=selectCases('rc88-full-'+profile+'-'+part);
   assert.equal(batch.length,254);
   // The transport indexes within each fixed slice. Convert back to the
   // global ordinal before checking the original 1,524-row sequence.
   assert.ok(batch.every((r,j)=>r.index===j));
   assert.match(batch[0].module,/\/forward$/);
   assert.match(batch.at(-1).module,/\/control-/);
   complete.push(...batch.map(r=>({...r,index:i*254+r.index})));
  }
  assert.deepEqual(complete,added);
 }
});

test('all 1,632 triple declarations are distinct and only three negative controls repeat older pair fixtures',()=>{
 const prior=new Map();
 for(const part of [0,1,2,3,4,5,6,'pairs','controls','stacks','constraints','variants','followup','transport','remedies','state'])
  for(const row of selectCases('rc88-full-asm-'+part))prior.set(row.sha256,[part,row.index]);
 const all=[...first,...added];
 assert.equal(new Set(all.map(r=>r.sha256)).size,1632);
 assert.deepEqual(all.filter(r=>prior.has(r.sha256)).map(r=>[r.index,r.module,...prior.get(r.sha256)]),[
  [345,'asm+sslo+tls/control-tls','controls',20],
  [385,'asm+pem+tls/control-tls','controls',22],
  [1013,'sslo+pem+tls/control-tls','controls',76]
 ]);
});

test('only fixed, bounded declarations survive catalog validation and duplicate-header checks',()=>{
 assert.ok(Object.isFrozen(added));
 for(const [i,r] of added.entries()){
  assert.ok(Object.isFrozen(r));
  assert.equal(r.index,i);
  assert.equal(hash(r.text),r.sha256);
  assert.ok(r.text.length<2048&&r.text.endsWith('\n'));
  assert.doesNotMatch(r.text,/['"\r\0@;]|password|credential|secret|admin-dn|\b(?:vcmp|ilx)\b/i);
  const rest=r.text.replace('sys provision sslo { level nominal }\n','');
  assert.doesNotMatch(rest,/\bprovision\b|^(?:create|modify|delete|save|load|run|submit)\b/m);
  const headers=r.text.split('\n').filter(l=>/^[a-z]/.test(l)).map(l=>l.split(' {')[0]);
  assert.equal(headers.length,new Set(headers).size);
 }
 assert.throws(()=>coverageCases(catalog,'custom'));
 assert.throws(()=>coverageCases([]));
 for(const [id,suffix] of [[1123,'\n'],[1091,' '],[1089,'; quit\n'],[1052,'secret\n'],[1122,'modify sys provision ltm level none\n']]){
  const altered=catalog.slice();
  const text=altered[id].text+suffix;
  altered[id]={...altered[id],text,sha256:hash(text)};
  assert.throws(()=>coverageCases(altered));
 }
});
