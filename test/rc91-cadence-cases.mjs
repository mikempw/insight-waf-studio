// A separate holdout varies the names, parent timing and service destination.
import {cadenceExamples} from '../public/rc91-probes-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function cadenceCases(){
 assert.equal(arguments.length,0);
 const out=cadenceExamples().map(({group,key,text},index)=>{
   assert.ok(text.length<1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
    /^ltm (?:monitor https?|monitor tcp|pool|node|virtual) \/Common\/inspect91_[a-z]{1,12} \{ [A-Za-z0-9_./:{}"\\* -]+ \}$/.test(line)));
   return Object.freeze({index,module:'cadence/'+group+'-'+key,text,sha256:sha(text)});
 });
 assert.equal(out.length,66);
 assert.equal(new Set(out.map(r=>r.sha256)).size,66);
 assert.equal(sha(JSON.stringify(out)),'dde62aa2108137af706c6c79c15eb9afe6c77eff64c53bc2cd54b0fd666f073c');
 return Object.freeze(out);
}
