// The real receipts cover declaration validation. All request traces, edits
// and rollback scenarios here are local models. They never open a socket.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {mountFlow} from '../public/rc91-flow.mjs';
import {rc29Cases} from './rc29-service.mjs';
import {h2Cases} from './rc91-h2-cases.mjs';
import {h2modeCases} from './rc91-h2mode-cases.mjs';
import {h2routerCases} from './rc91-h2router-cases.mjs';
import {h2extraCases} from './rc91-h2extra-cases.mjs';
import {fastpathCases} from './rc91-fastpath-cases.mjs';
import {fpcontrolCases} from './rc91-fpcontrol-cases.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.result=structuredClone(r)};
runInNewContext(read('../public/offline-worker.js'),ctx);
const request={source:'192.0.2.8',destination:'198.51.100.185',port:443,protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop'};
const main=h2Cases();
const example=id=>main.find(r=>r.module==='h2/'+id).text;

async function inspect(base,change='',q=request,undo=''){
 ctx.result=null;
 await ctx.onmessage({data:{base,change,network:'',mode:undo?8:change?1:3,strict:true,
  target:'17.5.1.6'+(undo?'\n'+undo:''),flow:JSON.stringify(q)}});
 const tx=ctx.result;
 assert.ok(tx?.flow&&!tx.error&&!tx.applied,tx?.error);
 assert.equal(tx.native_verified,false);
 assert.equal(tx.strict,true);
 assert.equal(tx.flow.request.protocol,q.protocol);
 assert.equal(tx.flow.request.destination,q.destination);
 if(change){
  assert.equal(tx.change_report.sha256.baseline,sha(base));
  assert.equal(tx.change_report.sha256.proposal,sha(change));
  if(undo)assert.equal(tx.change_report.sha256.rollback,sha(undo));
 }
 return tx.flow;
}
function check(trace,id){
 const card=trace.http_stack;
 assert.ok(['CONFIGURED','UNRESOLVED'].includes(card?.status),id);
 for(const field of ['native_verified','traffic_verified','tls_verified'])assert.equal(card[field],false,id);
 for(const field of ['negotiated_protocol','certificate','alpn','reused_connection','handshake','routing_verified'])assert.equal(card[field],undefined,id);
 if(card.status==='UNRESOLVED')assert.ok(trace.warnings.includes(card.reason),id);
 assert.ok(card.reason);
 return card;
}

test('archived RC.29 HTTP/2 comparison binds the client SSL profile and isolates the renegotiation setting',async()=>{
 const raw=read('rc29-results.json');
 assert.equal(sha(raw),'7d31852515a233d6cca320c14440e3994e433597e56455256e457a9854c88e1d');
 const receipt=JSON.parse(raw);
 assert.deepEqual([receipt.mode,receipt.unchanged,receipt.proposalVerified],['verify-merge',true,false]);
 const controls=rc29Cases.filter(r=>r.module.startsWith('http2/'));
 assert.equal(controls.length,8);
 for(const {module,text} of controls){
  const row=receipt.rows.find(r=>r.module===module);
  assert.equal(row.sha256,sha(text));
  const q={...request,destination:'198.51.100.91'};
  const trace=(await inspect(text,'',q)).before;
  const card=check(trace,module);
  assert.equal(trace.members.length,2);
  if(module==='http2/clientssl/disabled'){
   assert.equal(row.status,'ACCEPTED');
   assert.equal(card.status,'CONFIGURED');
   assert.equal(card.client_renegotiation,'disabled');
   assert.equal(card.client.http2,'/Common/http2');
   assert.equal(card.server.http2,null);
  }else{
   assert.notEqual(row.status,'ACCEPTED');
   assert.equal(card.status,'UNRESOLVED',module);
   if(/^http2\/clientssl\/(enabled|omitted)$/.test(module))assert.deepEqual(row.codes,['01070734']);
  }
 }
});

function expectedSide(text,side){
 const entries=[...text.split(' profiles { ')[1].split(' } source-address-translation')[0]
  .matchAll(/(\/Common\/[\w]+) \{ (?:context (clientside|serverside|all) )?\}/g)];
 const paths=entries.filter(([,path,scope])=>(scope===side+'side'||scope==='all'||!scope&&path!=='/Common/http2')).map(([,path])=>path);
 const field=re=>paths.find(path=>re.test(path))??null;
 return {transport:field(/\/(?:tcp|udp|fastL4)$/),http:field(/\/(?:http|h2r_http|h2extra_leaf)$/),http2:field(/\/http2$/),router:field(/\/httprouter$/),
  ssl:field(/\/(?:clientssl|serverssl|h2lab_client|h2mode_client|h2r_client|h2extra_client|fplab_client|fpcontrol_client)$/),oneconnect:field(/\/oneconnect$/)};
}
for(const [part,rows,pin] of [
 ['h2',main,'046be0eb53dff250ee2d6c72a73fe1d3abb953bb00706da6cb548304f98ed3cf'],
 ['h2mode',h2modeCases(),'72004eb18491c467d3eaaaa04935b1d05d5b0866adb243bc11c6d9c16a809bdf'],
 ['h2router',h2routerCases(),'a92f097ca7d850a909cb58fb9c8cca4281cc80fe7e93b8a23f0d71a81dc6ab5b'],
 ['h2extra',h2extraCases(),'336144f28af0cb7ae41cffc782a456b6e26f91c4708f22262e83dfe71a565917'],
 ['fastpath',fastpathCases(),'eee7d8fb996926feb9243dffc01562d7f52882b4ad5aaf18a147ab7e82488a2e'],
 ['fpcontrol',fpcontrolCases(),'ae8ccc902fa76bdc4425d70397688012b27dc956755517c105c0ce5827ff276b'],
]){
 test(part+' contexts on both sides stay separate from paired configuration results',async()=>{
  const raw=read('rc91-ve-matrix-'+part+'.json'),receipt=JSON.parse(raw);
  assert.equal(sha(raw),pin);
  assert.equal(receipt.inputs,sha(JSON.stringify(rows.map(r=>r.sha256))));
  assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],[true,true,false,false]);
  for(const {text,index,module:id} of rows){
   const destination=['fastpath','fpcontrol'].includes(part)?'198.51.100.186':request.destination;
   const q=text.includes('ip-protocol udp')?{source:request.source,destination,port:443,protocol:'udp'}:{...request,destination};
   const f=await inspect(text,'',q);
   if(part==='fastpath')assert.equal(f.before.virtual,'/Common/fplab_vip',id);
   if(part==='fpcontrol')assert.equal(f.before.virtual,'/Common/fpcontrol_vip',id);
   const mixed=text.includes('/Common/fastL4 { ')&&/\/Common\/(?:tcp|udp) \{ /.test(text);
   const triggered=mixed||/\/Common\/(?:http2|oneconnect|httprouter) | http-mrf-routing /.test(text)||
    /\/Common\/(?:fastL4|udp) /.test(text)&&/\/Common\/(?:http|clientssl|serverssl) |ltm profile client-ssl /.test(text);
   const card=f.before.http_stack;
   if(id==='h2mode/clear-fast'){
    assert.equal(f.review,true);
    assert.ok(f.before.warnings.some(w=>w.includes('FastL4')));
   }
   if(!triggered)assert.equal(card,undefined,id);
   else{
    assert.equal(f.review,true,id);
    check(f.before,id);
    if(id.endsWith('-implicit'))assert.equal(card.status,'UNRESOLVED',id);
    if(!text.includes('/Common/tcp { '))assert.equal(card.status,'UNRESOLVED',id);
    if(q.protocol==='udp'||text.includes('/Common/fastL4 ')){
     assert.equal(card.status,'UNRESOLVED',id);
     assert.match(card.reason,/TMM delivery is unconfirmed/,id);
     if(q.protocol==='udp')assert.match(card.reason,/UDP/,id);
     if(text.includes('/Common/fastL4 '))assert.match(card.reason,/FastL4/,id);
    }
    if(card.status==='CONFIGURED'){
     assert.equal(card.client.transport,'/Common/tcp',id);
     assert.equal(card.server.transport,'/Common/tcp',id);
     assert.equal(card.client.oneconnect,card.server.oneconnect,id);
     if(card.client.http2){
      assert.ok(card.client.ssl&&card.client.http,id);
      assert.equal(card.client_renegotiation,'disabled',id);
     }
     if(card.client.router){
      assert.equal(card.server.router,card.client.router,id);
      assert.equal(card.server.http2,null,id);
      assert.equal(card.client.oneconnect,null,id);
     }
    }
    if(id.endsWith('-mrfbad')||mixed&&!id.endsWith('-split-overlap')){
     assert.equal(card.status,'UNRESOLVED',id);
     assert.equal(card.http_mrf_routing,null);
     assert.equal(card.client_renegotiation,null);
     for(const side of ['client','server'])assert.ok(Object.values(card[side]).every(x=>x===null),id);
    }else{
     assert.equal(card.http_mrf_routing,text.includes('/Common/httprouter { context all }')?true:null,id);
     if(text.includes(' http-mrf-routing '))assert.equal(card.status,'UNRESOLVED',id);
     for(const side of ['client','server'])assert.deepEqual(card[side],expectedSide(text,side),id);
     assert.equal(card.client_renegotiation,text.match(/ renegotiation (\w+)/)?.[1]??null,id);
    }
   }
   for(const [i,{modules}] of receipt.profiles.entries()){
    const tx=await inspect(modeledBaseline(modules),text,q);
    const accepted=receipt.reports[i][index][1]==='ACCEPTED';
    if(triggered&&!accepted)assert.equal(card.status,'UNRESOLVED',id);
    assert.equal(tx.before.http_stack,undefined);
    if(!tx.after){
     assert.equal(accepted,false,id);
     assert.equal(tx.status,'NOT_RUN',id);
     continue;
    }
    assert.deepEqual(tx.after.http_stack,card,id);
    assert.equal(tx.changed_fields.includes('http_stack'),triggered,id);
    if(triggered){
     assert.equal(tx.review,true,id);
     if(!accepted)assert.equal(card.status,'UNRESOLVED',id);
    }
   }
  }
 });
}

test('synthetic upstream SNI options never imply delivery on FastL4 or datagram listeners',async()=>{
 for(const {text,module:id} of fastpathCases()){
  if(!/\/(?:origin|bridge)-fp-(?:udp|fastudp|fasttcp)-(?:plain|reuse)$/.test(id))continue;
  const udp=text.includes('ip-protocol udp');
  const q={source:request.source,destination:'198.51.100.186',port:443,protocol:udp?'udp':'tcp'};
  const synthetic=text.replace(' source-address-translation ',' serverssl-use-sni enabled source-address-translation ');
  const f=await inspect(synthetic,'',q);
  const h=check(f.before,id);
  assert.equal(f.before.pool,'/Common/fplab_pool');
  assert.equal(f.review,true,id);
  assert.equal(h.status,'UNRESOLVED',id);
  assert.match(h.reason,/server SNI setting cannot confirm/,id);
  assert.equal(h.server.ssl,'/Common/serverssl',id);
  assert.equal(f.before.sni.status,'UNRESOLVED',id);
  assert.equal(f.before.sni.serverssl_use_sni,true,id);
  assert.equal(f.before.sni.client_name_match,null,id);
  assert.equal(f.before.sni.tls_verified,false,id);
 }
});

test('a synthetic transport edit can expose a pool to UDP without demonstrating TLS delivery or verifying the undo',async()=>{
 const text=fastpathCases().find(r=>r.module==='fastpath/bridge-fp-tcp-plain').text;
 const change=p=>'modify ltm virtual /Common/fplab_vip ip-protocol '+p+' profiles replace-all-with { /Common/'+p+
  ' { } /Common/fplab_client { context clientside } /Common/serverssl { context serverside } }';
 const q={source:request.source,destination:'198.51.100.186',port:443,protocol:'udp'};
 for(const undo of ['tcp','udp']){
  const f=await inspect(text,change('udp'),q,change(undo));
  assert.equal(f.before.outcome,'NO_MATCH');
  assert.equal(f.after.outcome,'POOL');
  assert.equal(f.status,'INDETERMINATE');
  assert.equal(f.review,true);
  assert.ok(f.changed_fields.includes('http_stack'));
  const card=check(f.after,'datagram edit');
  assert.equal(card.status,'UNRESOLVED');
  assert.equal(card.server.transport,'/Common/udp');
  assert.equal(card.server.ssl,'/Common/serverssl');
  assert.equal(f.rollback.matches_modeled_path,undo==='tcp');
  assert.equal(ctx.result.rollback_gate.verified,false);
 }
});

test('a changed HTTP/2 context is visible under the same profile names and a wrong undo remains visible',async()=>{
 const context=side=>'modify ltm virtual /Common/h2lab_vip profiles replace-all-with { /Common/tcp { } /Common/http { context all } /Common/http2 { context '+side+' } /Common/h2lab_client { context clientside } /Common/serverssl { context serverside } }';
 for(const [undo,restored] of [['clientside',true],['all',false]]){
  const f=await inspect(example('bridge-standard'),context('all'),request,context(undo));
  assert.deepEqual(f.before.profiles,f.after.profiles);
  assert.deepEqual(f.changed_fields,['http_stack']);
  assert.equal(f.review,true);
  assert.equal(check(f.before,'client context').client.http2,'/Common/http2');
  assert.equal(check(f.after,'both contexts').client.http2,'/Common/http2');
  assert.equal(f.after.http_stack.server.http2,'/Common/http2');
  assert.equal(check(f.rollback.trace,undo).server.http2,restored?null:'/Common/http2');
  assert.equal(f.rollback.matches_modeled_path,restored);
 }
});

test('enabling upstream SNI never proves server profile selection, even with explicit request SNI',async()=>{
 const q={...request,sni:'shop.example.invalid'};
 const t=(await inspect(example('bridge-sni'),'',q)).before;
 assert.equal(check(t,'upstream SNI').status,'UNRESOLVED');
 assert.equal(t.sni.serverssl_use_sni,true);
 assert.equal(t.sni.client_name_match,null);
 assert.equal(t.sni.tls_verified,false);
 assert.equal(t.sni.upstream_name,undefined);
});

test('the trace panel rejects stale inputs and contradictory profile claims before displaying the path',async()=>{
 const profile='asm,ltm',baseline=modeledBaseline(profile),proposal=example('bridge-standard');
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
   edit(copy.flow.after.http_stack,copy);
   return copy;
  }});
  for(const [k,v] of Object.entries(request))control(k[0].toUpperCase()+k.slice(1)).value=String(v);
  control('Sni').value='';
  await control('Run').onclick();
  const card=walk(panel).find(n=>n.className==='flowHttpStack');
  assert.ok(card?.open);
  const content=walk(card).map(n=>n.textContent).join('\n');
  assert.match(content,/Client TLS renegotiation · disabled/);
  assert.match(content,/No protocol negotiation or traffic was tested/);
  assert.equal((content.match(/HTTP\/2 · \/Common\/http2/g)??[]).length,1);
  for(edit of [
   h=>{h.traffic_verified=true},
   h=>{h.server.transport='/Common/udp'},
   h=>{h.http_mrf_routing='enabled'},
   h=>{h.http_mrf_routing=true},
   h=>{h.server.router='/Common/unknown'},
   h=>{h.client.http2='/Common/unknown'},
   h=>{h.server.oneconnect='/Common/oneconnect'},
   h=>{h.server.http=null},
   h=>{h.client.http=h.server.http=null},
   h=>{h.client.http2=null;h.server.http2='/Common/http2'},
   h=>{h.client.ssl=null;h.client_renegotiation=null},
   h=>{h.client_renegotiation='enabled'},
   h=>{h.client.ssl=null},
   (_,tx)=>{tx.flow.request.destination='198.51.100.200'},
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
