// The same APM + Web Security services, with the default direction written
// out for TCP and HTTP. Do not change the directional TLS attachments.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {contextCases} from './rc91-contexts.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function explicitCases(catalog){
 assert.equal(arguments.length,1);
 const input=contextCases(catalog).filter(row=>row.module.includes('+apm')&&row.module.includes('/web-'));
 const cases=input.map(({text:source,module},index)=>{
  const text=source.replace(/\/Common\/(tcp|http) \{ \}/g,'/Common/$1 { context all }');
  assert.equal(text.split('{ context all }').length,index%2?2:3);
  assert.equal(text.replaceAll('{ context all }','{ }'),source);
  assert.equal(module.endsWith('/web-http'),index%2===0);
  return Object.freeze({index,module,text,sha256:sha(text)});
 });
 assert.equal(cases.length,32);
 assert.equal(new Set(cases.map(row=>row.sha256)).size,32);
 assert.equal(sha(JSON.stringify(cases)),'8966c5c6b7f207efc6b7d692c962b677bdf9b13b655a97549c78932f05303976');
 return Object.freeze(cases);
}
