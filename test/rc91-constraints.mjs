// Small, paired single-property controls. Never accept caller input. The
// same two inventory profiles are required for the control and its edit.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {groups} from './rc29-module-groups.mjs';
import {stacks} from './rc91-stacks.mjs';
import {combinations} from './rc91-combinations.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
export function constraints(catalog){
 const services=stacks(catalog),pairs=combinations(catalog,'pairs'),rows=[];
 function add(module,source,edits){
  const changes=[source,...edits.map(([from,to])=>{
   assert.equal(source.split(from).length,2);
   return source.replace(from,to);
  })];
  for(const [n,change] of changes.entries()){
   const text=(change.trimEnd()+'\n').replaceAll(/\/Common\/(?:st91|rc91|qa)_/g,'/Common/edge91_');
   assert.ok(text.length<=4096&&!/['\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b/i.test(text));
   rows.push(Object.freeze({index:rows.length,module:module+'/'+n,text,sha256:hash(text)}));
  }
 }
 for(const name of ['asm','afm','gtm'])
  add(name+'+net',pairs.find(p=>p.module===name+'+net').text,[['rc91_vlan','vlan']]);
 const edit=[':443 ip-protocol tcp',':443 ip-protocol udp'];
 for(const index of [0,4])add('service-'+index,services[index].text,[edit]);
 add('linked',services[62].text,[edit,
  ['vlans { /Common/st91_vlan','vlans { /Common/edge91_absent'],
  ['pools { /Common/st91_dnspool','pools { /Common/edge91_absent'],
  ['defaults-from /Common/serverssl','defaults-from /Common/edge91_absent'],
  ['policies { /Common/st91_enforce','policies { /Common/edge91_absent']
 ]);
 add('avr',groups.services.inputs.avr,[['defaults-from /Common/analytics','defaults-from /Common/edge91_absent']]);
 add('cgnat',groups.services.inputs.cgnat,[['4000-5000','5000-4000'],['4000-5000','5000-65536']]);
 add('pem',groups.services.inputs.pem,[['precedence 10','precedence -1'],['gate-status enabled','gate-status invalid']]);
 for(const key of ['dos','fps'])add(key,groups.edge.inputs[key],[['description qa','description qa app-service /Common/edge91_absent']]);
 add('application',catalog[1096].text,[['template none','template /Common/edge91_absent']]);
 add('irules',catalog[1090].text,[['HTTP_REQUEST','HTTP_REQUEST priority 1001'],['HTTP_REQUEST','NO_SUCH_EVENT']]);
 add('tls',catalog[1088].text,[['defaults-from','cert /Common/edge91_absent.crt defaults-from']]);
 add('asm',services[62].text.split('\n')[0],[['blocking-mode enabled','blocking-mode invalid'],['encoding utf-8','encoding nosuchcharset']]);
 assert.equal(rows.length,38);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 assert.equal(hash(JSON.stringify(rows)),'dbe32f7f47f6e9942cb61ae39a4795a61068802d02e1c80f7ef0f075996237e0');
 return rows;
}
