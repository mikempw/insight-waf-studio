// Only these fixed, deterministic merge texts are available to the lab tool.
import {fpcontrolExamples} from '../public/rc91-fpcontrol-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function fpcontrolCases(){
 assert.equal(arguments.length,0);
 const cases=fpcontrolExamples();
 assert.equal(cases.length,68);
 assert.equal(sha(JSON.stringify(cases)),'67c055c5a628e0aa5b3c90d853af2952c6f09310461a4d0cf80d2d5d6acbbc69');
 assert.equal(new Set(cases.map(c=>c.id)).size,68);
 assert.equal(new Set(cases.map(c=>c.text)).size,68);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/fpcontrol_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'fpcontrol/'+id,text,sha256:sha(text)});
 }));
}
