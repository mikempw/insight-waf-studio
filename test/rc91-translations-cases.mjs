// Only these fixed, deterministic merge texts are available to the lab tool.
import {translationsExamples} from '../public/rc91-translations-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function translationsCases(){
 assert.equal(arguments.length,0);
 const cases=translationsExamples();
 assert.equal(cases.length,40);
 assert.equal(sha(JSON.stringify(cases)),'ce9d3d65db51a5f506c2363b8c7ed8aeff6bed1c4a67496b2e08c1992cfa7b9f');
 assert.equal(new Set(cases.map(c=>c.id)).size,40);
 assert.equal(new Set(cases.map(c=>c.text)).size,40);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   line==='ltm snat-translation /Common/192.0.2.25 { tcp-idle-timeout 300 }'||
   /^(?:ltm (?:pool|node|virtual|snatpool|snat-translation)) \/Common\/snat91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'translations/'+id,text,sha256:sha(text)});
 }));
}
