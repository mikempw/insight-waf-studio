import {iroutecustomExamples} from './rc91-iroutecustom-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

// Pin every byte and independently limit the only event/action grammar
// allowed in this verification-only comparison.
export function iroutecustomCases(){
 assert.equal(arguments.length,0);
 const cases=iroutecustomExamples();
 assert.equal(cases.length,32);
 assert.equal(sha(JSON.stringify(cases)),'63d582c984955ec1981b319c7c8d8ccc4a782fb7ea756741cfc2283b186cf5aa');
 assert.equal(new Set(cases.map(c=>c.id)).size,32);
 assert.equal(new Set(cases.map(c=>c.text)).size,32);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1200&&text.endsWith('\n'));
  const lines=text.trimEnd().split('\n');
  assert.equal(lines.length,8);
  assert.equal(lines[4],'ltm rule /Common/api92_route {');
  assert.match(lines[5],/^    when (?:CLIENT_ACCEPTED|HTTP_REQUEST) \{ (?:pool \/Common\/api92_(?:origin|catalog|other)|if \{ (?:\[HTTP::path\] starts_with "\/v2"|\[HTTP::host\] eq "orders\.example\.invalid") \} \{ pool \/Common\/api92_(?:origin|catalog|other) \}) \}$/);
  assert.equal(lines[6],'}');
  for(const i of [0,1,2,3,7]){
   assert.match(lines[i],/^ltm (?:pool|node|virtual) \/Common\/api92_[a-z_]+ \{ [A-Za-z0-9_./:{} -]+ \}$/);
  }
  return Object.freeze({index,module:'iroutecustom/'+id,text,sha256:sha(text)});
 }));
}
