// Fixed service alternatives and one deliberate fault per corrected declaration.
// Input selection is internal. The lab harness accepts no caller declarations.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {generateServiceFix,serviceFixes} from '../public/rc88-service-fixes.mjs';
import {constraints} from './rc91-constraints.mjs';
import {transportCases} from './rc91-transport.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
export function remedyCases(catalog){
 assert.equal(arguments.length,1);
 const rows=[];
 function pair(name,good,from,to){
  assert.equal(good.split(from).length,2);
  for(const text of [good,good.replace(from,to)]){
   const bare=text.replace(/^ltm rule \/Common\/(vx|shopwest)_rule \{\n    when HTTP_REQUEST \{ return \}\n\}\n/m,'');
   assert.ok(text.endsWith('\n')&&text.length<=4096&&!/['\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b|ltm rule/i.test(bare));
   assert.ok(bare.trimEnd().split('\n').every(s=>/^(ltm |asm policy )/.test(s)));
   rows.push(Object.freeze({index:rows.length,module:name+(text===good?'/alternative':'/control'),text,sha256:hash(text)}));
  }
 }
 const services=new Set(serviceFixes.map(({index})=>generateServiceFix(index).corrected));
 assert.equal(services.size,22);
 for(const prefix of ['vx','shopwest'])for(const service of services){
  pair('service/'+prefix,service.replaceAll('/Common/qa_','/Common/'+prefix+'_'),
   ' pool /Common/'+prefix+'_pool profiles',' pool /Common/'+prefix+'_absent profiles');
 }
 const listeners=transportCases(catalog);
 for(const [i,proto,other] of [[73,'udp','tcp'],[74,'tcp','udp']]){
  pair('dns/'+proto,listeners[i].text.replace(':443 ',':53 '),'ip-protocol '+proto,'ip-protocol '+other);
 }
 pair('tls/tcp',listeners[76].text,'context clientside','context serverside');
 const edge=constraints(catalog);
 pair('cgnat',edge[18].text,'4000-5000','5000-65536');
 pair('tls/defaults',edge[33].text,'defaults-from /Common/clientssl','defaults-from /Common/edge91_absent');
 pair('asm/encoding',edge[35].text,'blocking-mode enabled','blocking-mode invalid');
 assert.equal(rows.length,100);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,100);
 assert.equal(hash(JSON.stringify(rows)),'c3c8860f0633f73d539444f2963e253842166f1136ef5f0a24cff65c8345f165');
 return rows;
}
