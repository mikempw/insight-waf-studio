// Paired receipts cover merge validation only. The SNI inputs, ClientHello
// names and modeled request paths in these tests are local examples.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {mountFlow} from '../public/rc91-flow.mjs';
import {sniCases} from './rc91-sni-cases.mjs';
import {tlsstackCases} from './rc91-tlsstack-cases.mjs';
import {tlsfixCases} from './rc91-tlsfix-cases.mjs';
import {hostnamesCases} from './rc91-hostnames-cases.mjs';
import {tlsparentCases} from './rc91-tlsparent-cases.mjs';
import {tlssequenceCases} from './rc91-tlssequence-cases.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.result=structuredClone(tx)};
runInNewContext(read('../public/offline-worker.js'),ctx);
const host='shop.example.invalid',api='api.example.invalid';
const request={source:'192.0.2.8',destination:'198.51.100.184',port:443,protocol:'tcp',
 hostname:host,uri:'/shop?redact=yes',sni:api.toUpperCase()};
async function inspect(base,change='',q=request,undo=''){
 ctx.result=null;
 await ctx.onmessage({data:{mode:undo?8:change?1:3,base,change,network:'',
  target:'17.5.1.6'+(undo?'\n'+undo:''),strict:true,flow:JSON.stringify(q)}});
 const tx=ctx.result;
 assert.ok(tx?.flow&&!tx.error&&!tx.applied,tx?.error);
 assert.equal(tx.native_verified,false);
 assert.equal(tx.strict,true);
 assert.equal(tx.flow.request.sni,q.sni?.toLowerCase()||undefined);
 assert.equal(tx.flow.request.hostname,q.hostname);
 assert.ok(!JSON.stringify(tx.flow).includes('redact=yes'));
 if(change){
  assert.equal(tx.change_report.sha256.baseline,sha(base));
  assert.equal(tx.change_report.sha256.proposal,sha(change));
  if(undo)assert.equal(tx.change_report.sha256.rollback,sha(undo));
 }
 return tx.flow;
}
function check(t,id){
 const s=t.sni;
 assert.ok(['CONFIGURED','UNRESOLVED'].includes(s.status),id);
 for(const field of ['native_verified','traffic_verified','tls_verified'])assert.equal(s[field],false,id);
 for(const field of ['certificate','server_name_match','upstream_name','selected_profile','handshake'])assert.equal(s[field],undefined,id);
 assert.ok(s.reason.length>0);
 for(const side of ['client','server']){
  assert.ok(Array.isArray(s[side])&&s[side].length<=8,id);
  if(s[side+'_default']!==null){
   assert.deepEqual(s[side].filter(r=>r.sni_default).map(r=>r.profile),[s[side+'_default']],id);
  }
 }
 if(s.status==='UNRESOLVED'){
  assert.equal(s.client_name_match,null,id);
  assert.equal(s.client_default,null,id);
  assert.equal(s.server_default,null,id);
  assert.ok(t.warnings.includes(s.reason),id);
 }
 return s;
}
const main=sniCases();
for(const [part,rows,digest] of [
 ['sni',main,'d19ef6e287c4439984f48cd8c4223301b28c75d257e2a0b2b3bc006d5756d596'],
 ['tlsstack',tlsstackCases(),'7f8e45ea6b483a7a58db57fbcdd41d808f4dde67375cae51de3242d35aca9dc8'],
 ['tlsfix',tlsfixCases(),'3c3c3e8233bec51ba73c54f7ba3d16dd78b2ae919de98880e6b829f4b27996a0'],
 ['hostnames',hostnamesCases(),'140d61b1e7a42e6a13ec28c131d8ebb3cf3c47e8f048d9f967846ac6ed92c2d6'],
 ['tlsparent',tlsparentCases(),'06ce66beac4fa54eb1f0461201f4cd1477703e03ad49c1506a00234c242ac244'],
 ['tlssequence',tlssequenceCases(),'0ba575e4848fc193284ceb88b939b2cfd1331f49324f83a355571d59a5f2ea4d'],
]){
 test(part+' declarations never turn a literal SNI match into proof of TLS or enforcement',async()=>{
  const raw=read('rc91-ve-matrix-'+part+'.json'),rc=JSON.parse(raw);
  assert.equal(sha(raw),digest);
  assert.equal(rc.inputs,sha(JSON.stringify(rows.map(r=>r.sha256))));
  assert.deepEqual([rc.validationOnly,rc.unchanged,rc.rollbackVerified,rc.deploymentEnabled],[true,true,false,false]);
  assert.deepEqual(rc.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  const stack=['tlsstack','tlsfix'].includes(part),prefix=stack?'/Common/tls91_':
   part==='hostnames'?'/Common/host91_':part==='tlsparent'?'/Common/base91_':'/Common/sni91_';
  for(const {text,index,module:id} of rows){
   const staged=part==='tlssequence'&&text.includes('/Common/qa_vip ');
   const q=staged?{...request,destination:'198.51.100.91'}:
    stack?{...request,destination:'198.51.100.181'}:request;
   const baseline=await inspect(text,'',q);
   assert.equal(baseline.review,true,id);
   const s=check(baseline.before,id);
   const name=id.slice(part.length+1);
   const group=name.split('-')[0],key=name.slice(group.length+1);
   if(stack&&['access','combined','classic','protected'].includes(group)){
    assert.equal(baseline.before.access.authentication_verified,false,id);
   }
   if(stack&&['waf','combined','protected'].includes(group)){
    assert.equal(baseline.before.waf.enforcement_verified,false,id);
   }
   if(part==='tlssequence'){
    if(group==='client'&&key.startsWith('late-'))assert.equal(s.status,'UNRESOLVED',id);
    else{
     const path=staged?'/Common/qa_tls_':'/Common/seq91_'+group+'_';
     assert.equal(s.status,'CONFIGURED',id);
     assert.equal(s[group+'_default'],path+'a',id);
     assert.equal(s[group][0].sni_require,key!=='standard',id);
     assert.equal(s.client_name_match,group==='client'?path+'b':null,id);
    }
   }else if(part==='tlsparent'){
    if(['detached','detached-named'].includes(key)){
     assert.deepEqual(s[group],[],id);
     assert.equal(s[group+'_default'],null,id);
     assert.equal(s.client_name_match,null,id);
     assert.ok(!JSON.stringify(s).includes(prefix));
    }
    if(key==='standard'){
     assert.equal(s.status,'CONFIGURED',id);
     assert.equal(s[group+'_default'],prefix+group+'_a',id);
     assert.equal(s[group][0].sni_require,true,id);
     assert.equal(s.client_name_match,null,id);
    }
    if(['parent-named','parent-optional','parent-wildcard'].includes(key)){
     assert.equal(s.status,group==='client'?'UNRESOLVED':'CONFIGURED',id);
     assert.equal(s[group+'_default'],group==='client'?null:prefix+group+'_a',id);
     assert.equal(s[group][0].server_name,host,id);
     assert.equal(s[group][0].sni_require,key!=='parent-optional',id);
     assert.equal(s.client_name_match,null,id);
    }
    if(['parent','parent-none'].includes(key)){
     assert.equal(s.status,group==='client'?'UNRESOLVED':'CONFIGURED',id);
    }
    if(['none','unset'].includes(key)){
     assert.equal(s.status,'CONFIGURED',id);
     assert.equal(s[group][0].server_name,null,id);
     assert.equal(s[group][0].sni_require,true,id);
    }
    if(['parent-disabled','wildcard'].includes(key))assert.equal(s.status,'UNRESOLVED',id);
   }else if(['standard','last','late','override','third','forward','disable','source'].includes(key)){
    assert.equal(s.status,'CONFIGURED',id);
    assert.equal(s.client_name_match,group==='server'?null:prefix+'client_b',id);
    const which=key==='last'?'b':'a';
    assert.equal(s.client_default,group==='server'?null:prefix+'client_'+which,id);
    assert.equal(s.server_default,group==='client'?null:prefix+'server_'+which,id);
    assert.equal(s.serverssl_use_sni,key==='forward'?true:key==='disable'?false:null,id);
    if(group==='server')assert.deepEqual(s.client,[{
     profile:'/Common/clientssl',server_name:null,sni_default:null,sni_require:null
    }]);
   }
   if(part!=='tlsparent'&&['same','shared','case','dot','wildcard','duplicate','collision','parent','backend','opposite','missing','wrong','swapped',
    'optional','require','require-all','require-last','mixed','anonymous','implicit','neither','both','auto','all',
    'same-wildcard','prefix-wildcard','inner-wildcard','leading-hyphen','empty-label','trailing-dot','ip','underscore'].includes(key)){
    assert.equal(s.status,'UNRESOLVED',id);
   }
   if(part==='hostnames'){
    if(['single-require','single-explicit','single-unnamed','inherited','override-default','parent-require',
     'both-inherited','both-none'].includes(key))assert.equal(s.status,'UNRESOLVED',id);
    if(['detached-require','detached-dot'].includes(key)){
     assert.equal(s.status,'CONFIGURED',id);
     assert.equal(s[group].length,1,id);
     assert.equal(s[group][0].profile,prefix+group+'_a',id);
     assert.equal(s.client_name_match,null,id);
    }
    if(key==='override-require'){
     assert.equal(s.status,group==='client'?'UNRESOLVED':'CONFIGURED',id);
     if(group==='server')assert.deepEqual(s[group].map(r=>[r.sni_default,r.sni_require]),[[true,true],[false,false]],id);
     assert.equal(s.client_name_match,null,id);
    }
   }
   for(const [i,{modules}] of rc.profiles.entries()){
    const f=await inspect(modeledBaseline(modules),text,q);
    assert.equal(f.before.sni,undefined,id);
    assert.equal(f.review,true,id);
    if(!f.after){
     assert.equal(f.status,'NOT_RUN',id);
     assert.notEqual(rc.reports[i][index][1],'ACCEPTED',id);
     continue;
    }
    assert.deepEqual(check(f.after,id),s,id);
    assert.ok(f.changed_fields.includes('sni'),id);
   }
  }
 });
}

test('HTTP host and SNI vary independently, including omitted and unmatched names',async()=>{
 const text=main.find(c=>c.module==='sni/bridge-standard').text;
 for(const [hostname,sni,expected] of [[api,host,'a'],[host,api,'b'],[host,'',null],[api,undefined,null],[host,'absent.invalid',null]]){
  const f=await inspect(text,'',{...request,hostname,sni});
  const card=check(f.before,'independent inputs');
  assert.equal(card.client_name_match,expected?'/Common/sni91_client_'+expected:null);
  assert.equal(card.client_default,'/Common/sni91_client_a');
  assert.equal(card.server_default,'/Common/sni91_server_a');
 }
});

test('synthetic interleaved client profile declarations keep inherited settings without claiming a match',async()=>{
 const {text}=tlssequenceCases().find(r=>r.module==='tlssequence/client-early-http-auto');
 const before=check((await inspect(text)).before,'ordered profiles');
 const lines=text.split('\n');
 [lines[2],lines[3]]=[lines[3],lines[2]];
 const edited=lines.join('\n').replaceAll('seq91_','interleaved_');
 const mixed=check((await inspect(edited)).before,'interleaved profiles');
 assert.equal(before.status,'CONFIGURED');
 assert.equal(mixed.status,'UNRESOLVED');
 assert.deepEqual(mixed.client,before.client.map(r=>({...r,profile:r.profile.replace('seq91_','interleaved_')})));
 assert.match(mixed.reason,/order/i);
});

test('the trace panel refuses contradictory worker defaults, anonymous profiles and unverified matches',async()=>{
 const profile='asm,ltm',baseline=modeledBaseline(profile);
 const proposal=main.find(c=>c.module==='sni/bridge-standard').text;
 await inspect(baseline,proposal);
 const original=structuredClone(ctx.result);
 const node=()=>({children:[],append(...items){this.children.push(...items)},
  replaceChildren(...items){this.children=items},setAttribute(){},add(){}});
 const panel=node(),walk=e=>[e,...e.children.flatMap(walk)];
 const control=id=>walk(panel).find(e=>e.id==='vFlow'+id);
 const previous={document:globalThis.document,Option:globalThis.Option};
 let edit=()=>{};
 try{
  globalThis.document={createElement:node};
  globalThis.Option=class{};
  await mountFlow(panel,{draft:{baseline,proposal,profile},original,current:()=>true,inspectFlow:async raw=>{
   assert.deepEqual(JSON.parse(raw),{...request,vlan:''});
   const copy=structuredClone(original);
   edit(copy.flow.after.sni);
   return copy;
  }});
  for(const [k,v] of Object.entries(request))control(k[0].toUpperCase()+k.slice(1)).value=String(v);
  await control('Run').onclick();
  assert.ok(walk(panel).some(n=>n.className==='flowSni'));
  assert.ok(walk(panel).some(n=>n.textContent==='Literal name match · /Common/sni91_client_b'));
  for(edit of [
   s=>{s.server_default=null;for(const r of s.server){r.sni_default=false;r.sni_require=true}},
   s=>{s.server[1].sni_require=true},
   s=>{for(const r of s.server)r.server_name=null},
   s=>{s.client_name_match=s.client_default},
   s=>{s.tls_verified=true},
   s=>{s.client[1].server_name=s.client[0].server_name.toUpperCase()},
  ]){
   await control('Run').onclick();
   assert.match(control('Status').textContent,/Could not confirm/);
   assert.equal(control('Result').children.length,0);
  }
 }finally{
  for(const [key,value] of Object.entries(previous)){
   if(value===undefined)delete globalThis[key];else globalThis[key]=value;
  }
 }
});

test('an unchanged list of attached profiles cannot mask a changed SNI name or an incomplete inverse',async()=>{
 const text=main.find(c=>c.module==='sni/bridge-standard').text;
 const modify='modify ltm profile client-ssl /Common/sni91_client_b server-name ';
 for(const [undo,expected] of [[api,true],['wrong.example.invalid',false]]){
  const f=await inspect(text,modify+'other.example.invalid',request,modify+undo);
  assert.equal(f.status,'CHANGED');
  assert.deepEqual(f.before.profiles,f.after.profiles);
  assert.deepEqual(f.changed_fields,['sni']);
  assert.equal(check(f.before,'original').client_name_match,'/Common/sni91_client_b');
  assert.equal(check(f.after,'edited').client_name_match,null);
  assert.equal(check(f.rollback.trace,'restored').client[1].server_name,undo);
  assert.equal(f.rollback.matches_modeled_path,expected);
 }
});
