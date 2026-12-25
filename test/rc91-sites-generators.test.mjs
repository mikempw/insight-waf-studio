// Fixed declarations only. These assertions do not imply GTM provisioning,
// a healthy monitor, a usable address, or appliance acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {stages} from './rc41-sites.mjs';
import {sitesExamples} from '../public/rc91-sites-examples.mjs';

const examples=sitesExamples(),groups=['dns','ltm','waf'];
const texts=new Map(examples.map(r=>[r.id,r.text]));
const lines=id=>texts.get(id).trimEnd().split('\n');
const dns=id=>lines(id).filter(s=>s.startsWith('gtm '));
const local=id=>lines(id).filter(s=>!s.startsWith('gtm '));
const wide='gtm wideip a /Common/site91.example.invalid { pools { /Common/site91_pool { order 0 } } }';

test('66 immutable fixed declarations contain only scoped single-line service objects',()=>{
 assert.equal(createHash('sha256').update(JSON.stringify(examples)).digest('hex'),
  'f5f3f57384b3bd19440fdbb6aa6c31fb4d6d00412789278271c507bb1ae4c877');
 assert.throws(()=>sitesExamples({}));
 assert.deepEqual(sitesExamples(),examples);
 assert.ok(Object.isFrozen(examples)&&examples.every(Object.isFrozen));
 assert.equal(texts.size,66);
 assert.equal(new Set(texts.values()).size,66);
 for(const {id,group,label,text} of examples){
  assert.ok(groups.includes(group)&&id.startsWith(group+'-')&&label.trim());
  assert.ok(Buffer.byteLength(text)<=5000&&text.endsWith('\n')&&!text.endsWith('\n\n'));
  assert.equal(lines(id).filter(s=>s===wide).length,1);
  for(const line of lines(id)){
   if(line!==wide)assert.match(line,/^(?:gtm (?:datacenter|monitor tcp|server|pool a)|ltm (?:node|pool|policy|virtual)|asm policy) \/Common\/site91_[a-z_]+ \{ [A-Za-z0-9_./:{} -]*\}$/);
   assert.doesNotMatch(line,/\b(?:create|modify|delete|submit|save|load sys|password|secret|key|cert|listener|self|provision)\b/i);
   for(const ip of line.match(/\b(?:\d+\.){3}\d+\b/g)??[]){
    assert.match(ip,/^(?:192\.0\.2\.111|198\.51\.100\.11[0-3])$/);
   }
   let depth=0;
   for(const brace of line.match(/[{}]/g)){
    depth+=brace==='{'?1:-1;
    assert.ok(depth>=0,id);
   }
   assert.equal(depth,0,id);
  }
 }
});

test('the prober variant converts the RC.41 GTM stages without carrying over lab addresses or listeners',()=>{
 const expected=stages.slice(0,8).map(cmd=>{
  const [,object,settings='']=/^create (gtm [a-z ]+ \/Common\/\S+)(?: (.+))?$/.exec(cmd);
  return (object+' { '+(settings?settings+' ':'')+'}').replaceAll(' add {',' {')
   .replaceAll('qa_dnspool','site91_pool').replaceAll('qa_','site91_')
   .replace('qa.example.invalid','site91.example.invalid')
   .replaceAll(/\b(east|west)_service/g,'site91_$1_service')
   .replaceAll('198.18.78.1','198.51.100.110').replaceAll('198.18.78.4','198.51.100.111')
   .replaceAll('198.18.78.5','198.51.100.112').replaceAll(':8443',':443');
 });
 assert.deepEqual(dns('dns-prober'),expected);
 assert.deepEqual(dns('dns-standard'),expected.filter(line=>!line.includes('site91_prober')));
});

test('all three groups reuse identical DNS controls and isolate drift from the local HTTPS service',()=>{
 const variants=examples.filter(r=>r.group==='dns').map(r=>r.id.slice(4));
 assert.equal(variants.length,22);
 for(const group of groups){
  const service=local(group+'-standard');
  assert.equal(service.length,{dns:0,ltm:3,waf:5}[group]);
  if(group!=='dns'){
   const vip=service.at(-1);
   assert.ok(vip.startsWith('ltm virtual /Common/site91_vip { destination /Common/198.51.100.111:443 ip-protocol tcp pool /Common/site91_origin '));
   assert.ok(vip.includes('/Common/clientssl { context clientside }'));
   assert.equal(vip.includes('/Common/websecurity'),group==='waf');
   assert.equal(vip.includes('policies { /Common/site91_front { } }'),group==='waf');
   assert.equal(service.some(s=>s.includes('asm enable policy /Common/site91_guard')),group==='waf');
  }
  for(const key of variants){
   assert.deepEqual(dns(group+'-'+key),dns('dns-'+key));
   assert.deepEqual(local(group+'-'+key),service);
  }
  const standard=texts.get(group+'-standard');
  assert.equal(standard.replaceAll(/(?<!\/Common\/)198\.51\.100\.111/g,'198.51.100.113'),texts.get(group+'-mismatch-address'));
  assert.equal(standard.replace('destination 198.51.100.111:443','destination 198.51.100.111:8443'),texts.get(group+'-mismatch-port'));
 }
});

test('negative controls remove one prerequisite, change one member or reorder unchanged declarations',()=>{
 const standard=dns('dns-standard');
 for(const [key,index] of Object.entries({dc:0,monitor:2,server:3,pool:5})){
  assert.deepEqual(dns('dns-missing-'+key),standard.filter((_,i)=>i!==index));
 }
 for(const key of ['dc','monitor','servers','pool']){
  const late=dns('dns-late-'+key);
  assert.notDeepEqual(late,standard);
  assert.deepEqual(late.toSorted(),standard.toSorted());
 }
 const base=texts.get('dns-standard');
 const east='/Common/site91_east_host:site91_east_service';
 const west='/Common/site91_west_host:site91_west_service';
 assert.equal(texts.get('dns-missing-virtual'),base.replace(' virtual-servers { site91_east_service { destination 198.51.100.111:443 monitor /Common/site91_tcp } }',''));
 assert.equal(texts.get('dns-wrong-member'),base.replace(east,'/Common/site91_east_host:site91_west_service'));
 assert.equal(texts.get('dns-duplicate-member'),base.replace(west,east));
 assert.equal(texts.get('dns-duplicate-order'),base.replace('member-order 1','member-order 0'));
 const pair=east+' { member-order 0 } '+west+' { member-order 1 }';
 assert.equal(texts.get('dns-reverse-members'),base.replace(pair,west+' { member-order 1 } '+east+' { member-order 0 }'));
});
