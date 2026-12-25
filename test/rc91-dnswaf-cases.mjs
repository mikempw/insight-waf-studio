// The appliance path accepts only this reviewed, deterministic catalog.
import {dnswafExamples} from '../public/rc91-dnswaf-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function dnswafCases(){
 assert.equal(arguments.length,0);
 const cases=dnswafExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'bc008dd9cb26e52e8cddf5d42484159910f821bcd064bf40337f7ad87119da26');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/site91_(east|west) \{ \}$/.test(line)||
   /^gtm wideip a \/Common\/(shop|other)\.example\.invalid \{ pools \{ \/Common\/site91_pool \{ order 0 \} \} \}$/.test(line)||
   /^(?:gtm (?:monitor tcp|server|pool a)|asm policy|ltm (?:pool|node|profile dns|virtual|policy)) \/Common\/(?:site91|waf91)_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'dnswaf/'+id,text,sha256:sha(text)});
 }));
}
