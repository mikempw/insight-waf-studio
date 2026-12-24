// Fixed verify-merge inputs. No user-supplied profiles, policy content or
// commands. Keep observed results separate from this independent fixture set.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {stacks} from './rc91-stacks.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const web=' /Common/websecurity { }';
const http=' /Common/http { }';
const persist=' persist { /Common/cookie { default yes } }';
function once(text,from,to){
 assert.equal(text.split(from).length,2,from);
 return text.replace(from,to);
}

export function contextCases(catalog){
 assert.equal(arguments.length,1);
 const rows=[];
 function add(module,text){
  assert.ok(text.length<=4096&&text.endsWith('\n')&&!/['"\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b|ltm rule/i.test(text));
  assert.equal(text.split('ltm virtual ').length,2);
  rows.push(Object.freeze({index:rows.length,module,text,sha256:hash(text)}));
 }
 for(const ref of stacks(catalog)){
  if(ref.index%2)continue;
  const base=ref.text.replaceAll('/Common/st91_','/Common/ctx91_');
  const linked=(id,text)=>add(ref.module+'/'+id,text);
  linked('forward',base);
  for(const profile of ['tcp','http'])for(const side of ['clientside','serverside']){
   const name='/Common/'+profile;
   linked(profile+'-'+side,once(base,name+' { }',name+' { context '+side+' }'));
  }
  // Cookie persistence also requires HTTP. Drop it in both declarations.
  // The ASM masks keep their policy. Other masks exercise the stock profile
  // alone. Each pair differs only in the HTTP attachment.
  let scoped=once(base,persist,'');
  if(!ref.module.split('+').includes('asm'))scoped=once(scoped,'profiles {','profiles {'+web);
  assert.equal(scoped.split(web).length,2);
  linked('web-http',scoped);
  linked('web-no-http',once(scoped,http,''));
 }
 // Minimal listeners separate one-sided profile contexts and the presence
 // of TLS from pool, persistence, policy and module-specific dependencies.
 const tls='clientssl:clientside serverssl:serverside';
 for(const bundle of [
  'tcp:all','tcp:clientside','tcp:serverside','tcp http',
  'tcp:all http:all','tcp:all http:clientside','tcp:all http:serverside',
  'tcp:clientside http:all','tcp:serverside http:all',
  'websecurity','tcp websecurity','tcp clientssl:clientside websecurity',
  'tcp serverssl:serverside websecurity','tcp '+tls+' websecurity',
  'tcp http '+tls+' websecurity','http websecurity'
 ]){
  const profiles=bundle.split(' ').map(item=>{
   const [name,side]=item.split(':');
   return '/Common/'+name+' { '+(side?'context '+side+' ':'')+'}';
  }).join(' ');
  add('listener/'+bundle,'ltm virtual /Common/ctx91_listener { destination /Common/198.51.100.96:443 ip-protocol tcp profiles { '+profiles+' } }\n');
 }
 assert.equal(rows.length,240);
 assert.equal(new Set(rows.map(row=>row.sha256)).size,rows.length);
 assert.equal(hash(JSON.stringify(rows)),'d6ed51441481ac6e74f39d02223dd2027a5caf7b8fdd7abbdcd97d2333d55675');
 return Object.freeze(rows);
}
