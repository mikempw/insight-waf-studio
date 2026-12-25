// Only these fixed, deterministic merge texts are available to the lab tool.
import {sitesExamples} from '../public/rc91-sites-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function sitesCases(){
 assert.equal(arguments.length,0);
 const cases=sitesExamples();
 assert.equal(cases.length,66);
 assert.equal(sha(JSON.stringify(cases)),'f5f3f57384b3bd19440fdbb6aa6c31fb4d6d00412789278271c507bb1ae4c877');
 assert.equal(new Set(cases.map(c=>c.id)).size,66);
 assert.equal(new Set(cases.map(c=>c.text)).size,66);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2100&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/site91_(?:east|west) \{ \}$/.test(line)||
   /^(?:gtm (?:datacenter|monitor tcp|server|pool a|wideip a)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/site91[a-z_0-9.]{1,53} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'sites/'+id,text,sha256:sha(text)});
 }));
}
