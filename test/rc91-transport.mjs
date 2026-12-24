// Fixed, credential-free verify-merge declarations. No command strings,
// credentials, endpoints or configuration are accepted from an MCP caller.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {stacks} from './rc91-stacks.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');

export function transportCases(catalog){
 const rows=[];
 function add(module,text){
  assert.ok(!/['\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b|ltm rule/i.test(text));
  assert.ok(text.length<=4096&&text.endsWith('\n'));
  rows.push(Object.freeze({index:rows.length,module,text,sha256:hash(text)}));
 }
 for(const row of stacks(catalog).filter(r=>r.index%2===0)){
  const reference=row.text.replaceAll('/Common/st91_','/Common/flow91_');
  assert.equal(reference.split(':443 ip-protocol tcp ').length,2);
  add(row.module+'/tcp',reference);
  add(row.module+'/udp',reference.replace(':443 ip-protocol tcp ',':443 ip-protocol udp '));
 }
 const profiles=[
  'tcp','udp','fastL4','tcp http','udp dns','tcp dns','tcp clientssl:clientside',
  'tcp serverssl:serverside','tcp clientssl:serverside','tcp serverssl:clientside',
  'tcp udp','tcp fastL4','udp http','udp clientssl:clientside','tcp http httpcompression',
  'tcp http oneconnect','tcp oneconnect','tcp websecurity','tcp http websecurity',
  'tcp clientssl:clientside serverssl:serverside','tcp clientssl','tcp serverssl',
  'tcp http clientssl:clientside serverssl:serverside','udp dns http'
 ];
 for(const bundle of profiles){
  const entries=bundle.split(' ').map(item=>{
   const [name,context]=item.split(':');
   return '/Common/'+name+' { '+(context?'context '+context+' ':'')+'}';
  }).join(' ');
  for(const proto of ['tcp','udp']){
   add('listener/'+bundle+'/'+proto,
    'ltm virtual /Common/flow91_listener { destination /Common/198.51.100.96:443 ip-protocol '+proto+' profiles { '+entries+' } }\n');
  }
 }
 assert.equal(rows.length,112);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 assert.equal(hash(JSON.stringify(rows)),'0ba3ec26c6c0c0072ddfab775ebfd848403c61427d8e120566ae2030a124fbcb');
 return rows;
}
