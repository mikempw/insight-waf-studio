// Only these fixed, deterministic merge texts are available to the lab tool.
import {queriesExamples} from '../public/rc91-queries-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function queriesCases(){
 assert.equal(arguments.length,0);
 const cases=queriesExamples();
 assert.equal(cases.length,36);
 assert.equal(sha(JSON.stringify(cases)),'33ab96826082612322207643e58f10c4c5dce3d05c56b22c226442e3acff6a66');
 assert.equal(new Set(cases.map(c=>c.id)).size,36);
 assert.equal(new Set(cases.map(c=>c.text)).size,36);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2700&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/site91_(?:east|west) \{ \}$/.test(line)||
   /^(?:gtm (?:datacenter|monitor tcp|server|pool a|wideip a)|asm policy|ltm (?:profile dns|pool|node|virtual|policy)) \/Common\/site91[a-z_0-9.]{1,53} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'queries/'+id,text,sha256:sha(text)});
 }));
}
