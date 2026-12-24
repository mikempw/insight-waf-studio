// Paired comparison of individual components and explicit settings. In
// particular no proposal here is allowed to stage a provisioning command.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {combinations} from './rc91-combinations.mjs';
import {settingsRows} from '../public/rc88-settings-draft.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
export function stateCases(catalog){
 assert.equal(arguments.length,1);
 const list=[];
 function add(module,text){
  assert.ok(text.length<2048&&text.endsWith('\n')&&!/['\0@\r]|secret|password|credential|\b(?:provision|ilx|vcmp)\b/i.test(text));
  list.push(Object.freeze({index:list.length,module,text,sha256:hash(text)}));
 }
 const provision='sys provision sslo { level nominal }\n';
 const controls=combinations(catalog,'controls');
 for(const pair of combinations(catalog,'pairs')){
  if(!pair.text.includes(provision))continue;
  for(const row of [pair,controls[pair.index]]){
   assert.equal(row.text.split(provision).length,2);
   add('component/'+pair.index+(row===pair?'/forward':'/control'),row.text.replace(provision,''));
  }
 }
 assert.equal(list.length,34);
 const service=list[0].text;
 const populated='ltm node /Common/rc91_backend { address 192.0.2.81 }\n'+
  service.replace('rc91_pool { }','rc91_pool { members { /Common/rc91_backend:443 { address 192.0.2.81 } } monitor /Common/https }');
 add('backend/forward',populated);
 add('backend/control',populated.replace('address 192.0.2.81','address 192.0.2.82'));
 for(const [kind,bad] of [
  ['ntp','sys ntp { servers { time.example.invalid } invalid-property true }\n'],
  ['schedule','sys url-db download-schedule urldb { status invalid }\n'],
  ['analytics','analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 65536 }\n']
 ]){
  const row=settingsRows.find(r=>r.kind===kind);
  add(kind+'/forward',row.change);
  add(kind+'/prior',row.prior);
  add(kind+'/control',bad);
 }
 assert.equal(list.length,45);
 assert.equal(new Set(list.map(s=>s.sha256)).size,list.length);
 assert.equal(hash(JSON.stringify(list)),'eb77c0a35a5ff37e351939d08453d4a589fc7d09e8aa60a378ec2fdf3d3eb644');
 return list;
}
