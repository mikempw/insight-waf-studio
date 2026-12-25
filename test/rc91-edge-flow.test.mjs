// Synthetic audits of the fixed publications, including invalid declarations.
// These exercise the shipped Rust/WASM trace without submitting a proposal,
// looking up a name, measuring traffic or contacting a device.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {privateExamples} from '../public/rc91-private-examples.mjs';

const examples=edgeExamples();
const privateCases=privateExamples();
const edge={prefix:'/Common/edge91_',client:'192.0.2.',web:'198.51.100.111',dns:'203.0.113.53',hostname:'edge91.example.invalid'};
const orders={prefix:'/Common/orders91_',client:'10.71.6.',web:'10.71.22.111',dns:'192.168.71.53',hostname:'orders91.example.invalid'};
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);

async function audit(base,client,path,scope=edge){
 const request={source:scope.client+client,...(path==='web'?
  {destination:scope.web,port:443,protocol:'tcp',hostname:scope.hostname,uri:'/shop?private=yes'}:
  {destination:scope.dns,port:53,protocol:path})};
 worker.result=null;
 await worker.onmessage({data:{base,change:'',network:'',mode:3,target:'17.5.1.6',strict:true,flow:JSON.stringify(request)}});
 const report=worker.result;
 assert.ok(report&&!report.error&&!report.applied,report?.error);
 assert.equal(report.native_verified,false);
 assert.equal(report.strict,true);
 assert.equal(report.flow.status,'BASELINE');
 assert.equal(report.flow.after,null);
 assert.equal(report.flow.review,true);
 const t=report.flow.before;
 assert.equal(t.pool,null);
 assert.equal(t.selected_member,undefined);
 assert.deepEqual(t.members,[]);
 return t;
}

// Explicit expectations, independent of the rule bodies and Rust output.
// The server's UDP and TCP listeners share an IP and port. A matching TCP
// client exception for HTTPS is not automatically a match on either.
function decision(key,path,client){
 const udp=path==='udp';
 const absent=path==='web'?key==='no-filter':key===path+'-filter';
 if(absent)return [null,0];
 if(key==='bad-action'||(!udp&&key==='reverse-range'))return [null,1];
 if(key==='unaligned'||key==='invalid')return [null,udp?3:1];
 if(key==='network'||key==='any')return ['accept',udp?3:1];
 if(udp){
  if(key==='udp-first')return ['drop',3];
  return client===(key==='udp-source'?9:8)?['accept',3]:['drop',4];
 }
 if(key==='order')return ['drop',1];
 if(key==='disabled'||(key==='dns-only'&&path==='web')||(key==='web-only'&&path==='tcp'))return ['drop',2];
 return client===8||key==='broader'?['accept',1]:['drop',2];
}

function verifyFirewall(t,group,key,path,client,label,prefix){
 if(path!=='web'&&group!=='shared'){
  assert.equal(t.firewall,undefined,label);
  return null;
 }
 const staged=group==='staged'||(path==='udp'&&key==='udp-staged');
 const f=t.firewall;
 assert.equal(f.native_verified,false,label);
 assert.equal(f.traffic_verified,false,label);
 assert.equal(f[staged?'enforced':'staged'],null,label);
 const d=f[staged?'staged':'enforced'];
 const [action,checked]=decision(key,path,client);
 if(key==='unaligned'||key==='invalid')assert.match(d.reason,/address|network/i,label);
 const protocol=path==='udp'?'udp':'tcp';
 assert.equal(d.checked,checked,label);
 assert.equal(d.policy,prefix+'filter'+(checked?'':path==='web'?'_absent':'_missing'),label);
 assert.equal(d.status,action?'MATCH':'UNRESOLVED',label);
 assert.equal(d.action,action,label);
 assert.equal(d.rule,action?(action==='accept'?'clients_':'otherwise_')+protocol:null,label);
 if(staged||action==='accept')return null;
 return action==='drop'?'AFM_DROP':'UNRESOLVED_FIREWALL';
}

function verifyDns(t,key,path,stop,label,prefix){
 const d=t.dns;
 const missing=path==='udp'&&key==='no-dns-profile';
 const unsupported=missing||(path==='udp'&&key==='udp-tcp');
 const expected=stop==='AFM_DROP'?'BLOCKED':stop||unsupported?'UNRESOLVED':'CANDIDATE';
 assert.equal(t.outcome,stop??'NO_POOL',label);
 assert.equal(t.waf,undefined,label);
 assert.equal(d.status,expected,label);
 assert.equal(d.transport,path,label);
 assert.equal(d.profile,missing?null:prefix+'query',label);
 assert.equal(d.wide_ip_count,1,label);
 for(const field of ['native_verified','traffic_verified','response_verified'])assert.equal(d[field],false,label);
 assert.ok(t.warnings.includes(d.reason),label);
 assert.doesNotMatch(JSON.stringify(d),/192\.0\.2\.|\.example\.invalid|private|198\.51\.100\.|10\.71\.|192\.168\.71\./,label);
 if(expected==='CANDIDATE'){
  // A declaration count includes incomplete GTM services. A configured
  // listener is never evidence of a usable answer or selected site.
  assert.match(d.reason,/do not prove a DNS response/,label);
  assert.equal(d.answer,undefined,label);
  assert.equal(d.selected_site,undefined,label);
 }
}

function verifyHttps(t,key,stop,label,prefix){
 assert.equal(t.dns,undefined,label);
 assert.equal(t.outcome,stop??'UNRESOLVED_POLICY',label);
 if(stop){
  assert.equal(t.waf,undefined,label);
  assert.equal(t.default_pool,undefined,label);
  return;
 }
 const unresolved=['no-guard','no-security','no-http','wrong-side','no-origin'].includes(key);
 const w=t.waf;
 assert.equal(w.status,unresolved?'UNRESOLVED':'SELECTED',label);
 assert.equal(w.native_verified,false,label);
 assert.equal(w.enforcement_verified,false,label);
 assert.equal(w.candidate_pool,unresolved?null:prefix+'origin',label);
 assert.equal(w.policy,unresolved?null:prefix+'guard',label);
 assert.equal(w.rule,unresolved?null:'protect',label);
 assert.equal(w.blocking,unresolved?null:true,label);
 if(key==='no-tls'){
  assert.equal(w.client_ssl,false,label);
  assert.match(w.reason,/plaintext HTTP on port 443/,label);
  assert.ok(t.warnings.includes(w.reason),label);
 }else if(!unresolved){
  assert.equal(w.client_ssl,true,label);
  assert.match(w.reason,/assumes successful TLS termination/,label);
 }
}

async function exercise(rows,scope){
 const {prefix}=scope;
 const seen=new Set(),counts={};
 for(const {text,id,group} of rows){
  const key=id.slice(group.length+1);
  for(const client of [8,9])for(const path of ['udp','tcp','web']){
   const label=[id,client,path].join('/');
   assert.ok(!seen.has(label),label);
   seen.add(label);
   const t=await audit(text,client,path,scope);
   const status=path+':'+(t.dns?.status??t.waf?.status??t.outcome);
   counts[status]=(counts[status]??0)+1;
   if((path==='udp'&&key==='udp-port')||(path==='web'&&key==='service-port')){
    assert.equal(t.outcome,'NO_MATCH',label);
    for(const name of ['dns','waf','firewall'])assert.equal(t[name],undefined,label);
    continue;
   }
   assert.equal(t.virtual,prefix+(path==='web'?'vip':'listener_'+path),label);
   assert.equal(t.match.exact_port,true,label);
   const stop=verifyFirewall(t,group.replace(/^private-/,''),key,path,client,label,prefix);
   if(path==='web')verifyHttps(t,key,stop,label,prefix);
   else verifyDns(t,key,path,stop,label,prefix);
  }
 }
 assert.equal(seen.size,rows.length*6);
 return counts;
}

test('74 edge declarations × two synthetic sources × UDP DNS, TCP DNS and HTTPS remain separate configured paths',async()=>{
 assert.equal(examples.length,74);
 const counts=await exercise(examples,edge);
 assert.deepEqual(counts,{
  'udp:CANDIDATE':103,'udp:BLOCKED':25,'udp:UNRESOLVED':14,'udp:NO_MATCH':6,
  'tcp:CANDIDATE':115,'tcp:BLOCKED':27,'tcp:UNRESOLVED':6,
  'web:SELECTED':63,'web:AFM_DROP':47,'web:UNRESOLVED_FIREWALL':12,
  'web:UNRESOLVED':20,'web:NO_MATCH':6
 });
});

test('51 RFC 1918 declarations preserve the source prefix, transport and enforcement scope across 306 probes',async()=>{
 assert.equal(privateCases.length,51);
 const counts=await exercise(privateCases,orders);
 assert.deepEqual(counts,{
  'udp:CANDIDATE':75,'udp:BLOCKED':13,'udp:UNRESOLVED':14,
  'tcp:CANDIDATE':85,'tcp:BLOCKED':13,'tcp:UNRESOLVED':4,
  'web:SELECTED':52,'web:AFM_DROP':24,'web:UNRESOLVED_FIREWALL':12,
  'web:UNRESOLVED':8,'web:NO_MATCH':6
 });
});

test('a /0 selector covers a source outside the private /24, but neither proves delivery',async()=>{
 for(const path of ['udp','tcp','web']){
  for(const suffix of ['network','any']){
   const {text}=privateCases.find(r=>r.id==='private-shared-'+suffix);
   const t=await audit(text,8,path,{...orders,client:'10.71.7.'});
   assert.equal(t.firewall.enforced.action,suffix==='network'?'drop':'accept');
   assert.equal(t.firewall.traffic_verified,false);
   if(path==='web')verifyHttps(t,suffix,suffix==='network'?'AFM_DROP':null,suffix,orders.prefix);
   else verifyDns(t,suffix,path,suffix==='network'?'AFM_DROP':null,suffix,orders.prefix);
  }
 }
});

test('synthetic missing fallback and identical transport overlap never imply an allowed query',async()=>{
 const {text}=examples.find(r=>r.id==='shared-standard');
 for(const path of ['udp','tcp']){
  const fallback=' otherwise_'+path+' { action drop ip-protocol '+path+' }';
  const removed=text.replace(fallback,'');
  assert.notEqual(removed,text);
  const unknown=await audit(removed,9,path);
  assert.equal(unknown.firewall.enforced.status,'NO_MATCH');
  assert.equal(unknown.firewall.enforced.action,null);
  assert.equal(unknown.outcome,'UNRESOLVED_FIREWALL');
  assert.equal(unknown.dns.status,'UNRESOLVED');
  assert.equal((await audit(removed,8,path)).dns.status,'CANDIDATE');
  const listener='ltm virtual '+edge.prefix+'listener_'+path;
  const line=text.split('\n').find(s=>s.startsWith(listener+' '));
  const duplicate=text+line.replace(listener,listener+'_other')+'\n';
  const tied=await audit(duplicate,8,path);
  assert.equal(tied.outcome,'AMBIGUOUS');
  assert.equal(tied.dns,undefined);
  assert.equal(tied.firewall,undefined);
  assert.equal((await audit(duplicate,8,path==='tcp'?'udp':'tcp')).dns.status,'CANDIDATE');
 }
});
