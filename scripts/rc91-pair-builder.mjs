// Produce only the 29 fixed, synthetic object templates used by the two
// digest-pinned pair suites. No target inventory or appliance result is input.
import assert from 'node:assert/strict';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {combinations} from '../test/rc91-combinations.mjs';

export async function pairTemplates(){
 await prepareFull();
 const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
 const source=catalog.map(c=>c.text.replaceAll('/Common/qa_','/Common/rc91_'));
 const used=new Set();
 function split(text){
  const keys=[];
  while(text){
   const hits=[];
   source.forEach((s,i)=>{if(s&&text.startsWith(s))hits.push(i)});
   assert.equal(hits.length,1);
   const [key]=hits;
   assert.ok(!/['\r\0@]|password|credential|secret|\bvcmp\b/i.test(source[key]));
   used.add(key);keys.push(key);
   text=text.slice(source[key].length);
  }
  return keys;
 }
 const controls=combinations(catalog,'controls');
 const rows=combinations(catalog,'pairs').map(({module,text,index})=>{
  const base=split(text),variant=split(controls[index].text);
  assert.equal(base.length,2);
  assert.ok([2,3].includes(variant.length));
  assert.equal(controls[index].module,module+(variant.length===3?'+missing-tls':''));
  assert.equal(variant.filter((k,i)=>k!==base[i]).length,1);
  return [module,base,variant];
 });
 assert.equal(used.size,29);
 const templates=Object.fromEntries([...used].map(i=>[i,source[i]]));
 return '// Generated from fixed synthetic inputs by scripts/rc91-pair-builder.mjs.\n'+
  'export const templates='+JSON.stringify(templates,null,1)+';\n'+
  'export const pairs=[\n'+rows.map(row=>JSON.stringify(row)).join(',\n')+'\n];\n';
}
if(import.meta.main)process.stdout.write(await pairTemplates());
