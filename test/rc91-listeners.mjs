// Recheck the five minimal Web Security rejections with exactly one
// attachment restored. Do not add client or server TLS to repair HTTP.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {contextCases} from './rc91-contexts.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');

export function listenerCases(catalog){
 assert.equal(arguments.length,1);
 const rows=[];
 for(const {text,module} of contextCases(catalog).slice(233,238)){
  assert.ok(module.startsWith('listener/')&&text.includes('/Common/websecurity { }'));
  assert.ok(!text.includes('/Common/http '));
  const position=text.includes('/Common/tcp { }')?' /Common/tcp { }':' profiles {';
  const withHttp=text.replace(position,position+' /Common/http { }');
  assert.equal(withHttp.replace(' /Common/http { }',''),text);
  for(const change of [text,withHttp]){
   rows.push(Object.freeze({index:rows.length,module:module+(change===text?'/original':'/http'),
    text:change,sha256:hash(change)}));
  }
 }
 assert.equal(rows.length,10);
 assert.equal(new Set(rows.map(row=>row.sha256)).size,10);
 assert.equal(hash(JSON.stringify(rows)),'34423c651ce22f7a019253172663969830b324d3512cddc82b5c97c89398158b');
 return Object.freeze(rows);
}
