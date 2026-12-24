// One linked HTTPS service across all five optional dimensions. Change a
// single reference at a time. No arbitrary input is accepted by the VE tool.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {stacks} from './rc91-stacks.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');

export function linkCases(catalog){
 assert.equal(arguments.length,1);
 const rows=[];
 for(const [i,ref] of stacks(catalog).entries()){
  if(i%2)continue;
  const add=(fault,text)=>{
   assert.ok(text.length<=4096&&!/['\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b|ltm rule/i.test(text));
   rows.push(Object.freeze({index:rows.length,module:ref.module+'/'+fault,text,sha256:sha(text)}));
  };
  add('forward',ref.text);
  const change=(fault,needle)=>{
   assert.equal(ref.text.split(needle).length,2,needle);
   const broken=needle.replace(/\/Common\/[a-z0-9_]+/,'/Common/st91_gap');
   assert.notEqual(broken,needle);
   add(fault,ref.text.replace(needle,broken));
  };
  change('server-profile','/Common/st91_guard_tls { context serverside }');
  change('tls-parent','defaults-from /Common/serverssl');
  change('monitor','monitor /Common/https');
  const families=ref.module.split('+');
  if(families.includes('asm')){
   change('asm-action','asm enable policy /Common/st91_guard');
   change('ltm-policy','policies { /Common/st91_enforce');
  }
  if(families.includes('apm')){
   change('apm-policy','{ access-policy /Common/st91_ap ');
   change('apm-profile','/Common/st91_access { }');
  }
  if(families.includes('afm'))change('firewall','fw-enforced-policy /Common/st91_edge');
  if(families.includes('gtm'))change('dns-pool','pools { /Common/st91_dnspool');
  if(families.includes('net'))change('vlan','vlans { /Common/st91_vlan');
 }
 assert.equal(rows.length,240);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 assert.equal(sha(JSON.stringify(rows)),'aea50a298769c39eb2362ded88e34ab01bcd5fcd4395a82ffd9dcb6a0b77a017');
 return Object.freeze(rows);
}
