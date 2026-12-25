// Only these fixed, deterministic merge texts are available to the lab tool.
import {httpproxyExamples} from '../public/rc91-httpproxy-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function httpproxyCases(){
 assert.equal(arguments.length,0);
 const cases=httpproxyExamples();
 assert.equal(cases.length,30);
 assert.equal(sha(JSON.stringify(cases)),'8f05a9efbd62fc6dc4d2404b55d865a62e3d4fded5c5feb8c19586f71d3eb44a');
 assert.equal(new Set(cases.map(c=>c.id)).size,30);
 assert.equal(new Set(cases.map(c=>c.text)).size,30);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   line==='net dns-resolver /Common/stick91_resolver { }'||
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:profile http|pool|node|virtual|policy)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'httpproxy/'+id,text,sha256:sha(text)});
 }));
}
