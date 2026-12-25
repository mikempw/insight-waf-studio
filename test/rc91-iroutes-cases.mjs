import {iroutesExamples} from '../public/rc91-iroutes-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

// Pin every byte and independently limit the only event/action grammar
// allowed in this verification-only comparison.
export function iroutesCases(){
 assert.equal(arguments.length,0);
 const cases=iroutesExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'3a580e17d5b008c8022068b790682f78dd0d3096381442048977b25ebdfaca84');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1200&&text.endsWith('\n'));
  const lines=text.trimEnd().split('\n');
  assert.equal(lines.length,8);
  assert.equal(lines[4],'ltm rule /Common/ir91_choose {');
  assert.match(lines[5],/^    when (?:CLIENT_ACCEPTED|HTTP_REQUEST) \{ (?:pool \/Common\/ir91_(?:main|shop|absent)|if \{ (?:\[HTTP::path\] starts_with "\/shop"|\[HTTP::host\] eq "shop\.example\.invalid") \} \{ pool \/Common\/ir91_(?:main|shop|absent) \}) \}$/);
  assert.equal(lines[6],'}');
  for(const i of [0,1,2,3,7]){
   assert.match(lines[i],/^ltm (?:pool|node|virtual) \/Common\/ir91_[a-z_]+ \{ [A-Za-z0-9_./:{} -]+ \}$/);
  }
  return Object.freeze({index,module:'iroutes/'+id,text,sha256:sha(text)});
 }));
}
