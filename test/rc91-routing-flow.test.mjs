// Synthetic requests only. Configuration acceptance does not demonstrate
// HTTP routing on TMM. No request below leaves the offline WASM worker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {routingExamples} from '../public/rc91-routing-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=s=>createHash('sha256').update(s).digest('hex');
const cases=new Map(routingExamples().map(r=>[r.id,r.text]));
const target='17.5.1.6',base=modeledBaseline('asm,ltm');
const request={source:'192.0.2.25',destination:'198.51.100.96',port:80,
 protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop/cart'};
const main='/Common/route91_main',shop='/Common/route91_shop',policy='/Common/route91_routes';
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
runInNewContext(read('../public/offline-worker.js'),ctx);

async function run(input){
 ctx.result=null;
 await ctx.onmessage({data:{strict:true,target,network:'',...input}});
 const r=ctx.result;
 assert.ok(r&&!r.error,r?.error);
 assert.equal(r.native_verified,false);
 return r;
}
async function merge(id,patch={},options={}){
 const change=options.change??cases.get(id);
 assert.ok(change,id);
 const input={base,change,mode:1,flow:JSON.stringify({...request,...patch}),...options};
 const r=await run(input);
 const report=r.change_report;
 assert.equal(report.sha256.baseline,sha(input.base));
 assert.equal(report.sha256.proposal,sha(change));
 assert.equal(r.strict,true);
 assert.equal(r.mode,'merge');
 if(input.flow){
  assert.equal(report.traffic.flow,r.flow.status);
  assert.equal(r.flow.before.outcome,'NO_MATCH');
  if(r.forward_status==='FAIL'){
   assert.equal(r.flow.status,'NOT_RUN');
   assert.equal(r.flow.after,null);
  }
 }
 if(r.status!=='PASS')assert.equal(r.rollback_gate.verified,false);
 return r;
}
function route(trace,pool,rule){
 assert.equal(trace.outcome,'POOL');
 assert.equal(trace.virtual,'/Common/route91_vip');
 assert.equal(trace.pool,pool);
 assert.equal(trace.rule,rule);
 assert.equal(trace.members.length,1);
 assert.equal(trace.members[0].member,pool+'_node:8080');
 assert.equal(trace.members[0].address,pool===shop?'192.0.2.62':'192.0.2.61');
}
function unresolved(trace,id){
 assert.equal(trace.outcome,'UNRESOLVED_POLICY',id);
 assert.equal(trace.pool,null,id);
 assert.equal(trace.rule,undefined,id);
 assert.deepEqual(trace.members,[],id);
 assert.ok(trace.warnings.length,id);
}

test('tracing every fixed routing declaration cannot convert an invalid configuration into a successful route',async()=>{
 assert.equal(cases.size,123);
 for(const id of cases.keys()){
  const original=await merge(id,{},{flow:undefined});
  const r=await merge(id);
  assert.equal(r.forward_status,original.forward_status,id);
  if(original.status!=='PASS')assert.notEqual(r.status,'PASS',id);
  if(r.flow.after?.outcome==='UNRESOLVED_POLICY'){
   unresolved(r.flow.after,id);
   assert.equal(r.flow.status,'INDETERMINATE');
   assert.equal(r.flow.review,true);
  }
 }
});

test('HTTP host and path predicates are independently necessary on a combined rule',async()=>{
 for(const [hostname,uri,hostHit,pathHit] of [
  [request.hostname,'/shop/cart',true,true],['SHOP.EXAMPLE.INVALID','/shop',true,true],
  ['other.example.invalid','/shop/cart',false,true],[request.hostname,'/products',true,false],
  ['other.example.invalid','/products',false,false]
 ]){
  for(const [kind,hits] of [['host',[hostHit]],['path',[pathHit]],['both',[hostHit,pathHit]]]){
   const {flow}=await merge(kind+'-standard',{hostname,uri});
   const trace=flow.after,matched=hits.every(Boolean);
   route(trace,matched?shop:main,matched?'shop':undefined);
   assert.equal(trace.policy,policy);
   assert.equal(trace.default_pool,main);
   assert.equal(trace.rules_checked.length,1);
   assert.equal(trace.rules_checked[0].matched,matched);
   assert.deepEqual(trace.rules_checked[0].conditions.map(c=>c.matched),hits);
  }
 }
 const detached=await merge('both-unattached');
 route(detached.flow.after,main);
 assert.equal(detached.flow.after.policy,undefined);
 const missing=await merge('both-no-default',{uri:'/products'});
 assert.equal(missing.flow.after.outcome,'NO_POOL');
 assert.equal(missing.flow.review,true);
 assert.notEqual(missing.status,'PASS');
});

test('draft declarations hold the request for publication review while invalid HTTP contexts fail',async()=>{
 for(const key of ['host','path','both']){
  const draft=await merge(key+'-draft');
  assert.equal(draft.status,'REVIEW');
  assert.equal(draft.forward_status,'PASS');
  assert.equal(draft.change_report.decision,'BLOCK');
  assert.ok(draft.change_report.factors.some(f=>f.code==='POLICY_DRAFT'&&f.points===80));
  unresolved(draft.flow.after,key);
  assert.equal(draft.rollback_gate.verified,false);
  for(const context of ['client','server']){
   const invalid=await merge(key+'-'+context);
   assert.equal(invalid.forward_status,'FAIL');
   assert.ok(invalid.findings.some(f=>f.code==='HTTP_CONTEXT_INCOMPLETE'&&f.level==='FAIL'));
   assert.equal(invalid.flow.status,'NOT_RUN');
  }
 }
});

test('an inverse never resolves ambiguous order, implicit forwarding or shadowed routes',async()=>{
 for(const [code,ids] of [
  ['POLICY_ORDINAL',['order-omitted','order-partial','order-tie']],
  ['POLICY_SHADOW',['order-catch-all','order-prefix-first','order-same']],
  ['POLICY_SELECT',['rule-no-select']],
  ['POLICY_URI_HOST',['fields-bad-path']],
  ['POLICY_MULTIPLE_FORWARD',['rule-duplicate-actions']],
  ['POLICY_ACTION_INDEX',['rule-duplicate-action-id']],
  ['POLICY_CONDITION_INDEX',['rule-duplicate-condition-id']]
 ])for(const id of ids){
  const tx=await merge(id);
  assert.equal(tx.forward_status,'PASS',id);
  assert.equal(tx.change_report.decision,'BLOCK',id);
  assert.ok(tx.change_report.factors.some(f=>f.code===code&&f.points===80),id);
  if(code==='POLICY_SHADOW'){
   route(tx.flow.after,shop,'store');
   assert.equal(tx.rollback_gate.verified,true,id);
  }else{
   unresolved(tx.flow.after,id);
   assert.equal(tx.rollback_gate.verified,false,id);
  }
 }
});

test('path-only rules ignore the query, whole URI rules compare it, and trace output redacts it',async()=>{
 const token='private-marker-7391';
 for(const [id,uri,field,match] of [
  ['match-path-exact','/shop?x='+token,'path',true],
  ['match-uri-exact','/shop/cart','uri',true],
  ['match-uri-exact','/shop/cart?x='+token,'uri',false],
  ['match-uri-contains','/find?next=/shop/cart&x='+token,'uri',true],
  ['match-path-contains','/find?next=/shop/cart&x='+token,'path',false]
 ]){
  const r=await merge(id,{uri});
  const trace=r.flow.after;
  route(trace,match?shop:main,match?'shop':undefined);
  assert.equal(trace.rules_checked[0].conditions[0].field,field);
  assert.equal(r.flow.request.path,uri.split('?')[0]);
  assert.equal(r.flow.request.query_supplied,uri.includes('?'));
  assert.ok(!JSON.stringify(r).includes(token));
 }
});

test('operators, case and alternative values change the modeled target without changing the default pool',async()=>{
 for(const [id,patch,expected] of [
  ['match-host-sensitive',{hostname:'SHOP.EXAMPLE.INVALID'},false],
  ['match-host-insensitive',{hostname:'SHOP.EXAMPLE.INVALID'},true],
  ['match-path-sensitive',{uri:'/Shop'},false],['match-path-insensitive',{uri:'/Shop'},true],
  ['match-host-suffix',{hostname:'west.shop.example.invalid'},true],
  ['match-host-prefix',{hostname:'shop.example.invalid.other'},true],
  ['match-path-negative',{uri:'/shop'},false],['match-path-negative',{uri:'/other'},true],
  ['match-uri-suffix',{uri:'/prefix/shop/cart'},true],['match-uri-suffix',{uri:'/shop/cart/extra'},false],
  ['fields-hosts',{hostname:'store.example.invalid'},true],['fields-paths',{uri:'/store/checkout'},true]
 ]){
  const {flow}=await merge(id,patch);
  route(flow.after,expected?shop:main,expected?'shop':undefined);
  assert.equal(flow.after.default_pool,main);
  const condition=flow.after.rules_checked[0].conditions[0];
  assert.equal(condition.negated,id.endsWith('-negative'));
  assert.equal(condition.case_sensitive,id.endsWith('-sensitive'));
 }
});

test('first-match rules honor ordinal order, short-circuiting and explicit fallback actions',async()=>{
 for(const [id,patch,rule,ordinals] of [
  ['specific-first',{},'store',[0]],['specific-first',{uri:'/shop/other'},'other',[0,1]],
  ['prefix-first',{},'store',[0]],['reversed',{},'other',[0]],
  ['gap',{uri:'/shop/other'},'other',[1,20]],['fallback',{uri:'/help'},'other',[0,1]],
  ['host-path',{hostname:'other.example.invalid'},'other',[0,1]],
  ['path-host',{uri:'/elsewhere'},'other',[0,1]]
 ]){
  const {flow}=await merge('order-'+id,patch);
  route(flow.after,rule==='store'?shop:main,rule);
  assert.deepEqual(flow.after.rules_checked.map(r=>r.ordinal),ordinals);
  assert.equal(flow.after.rules_checked.at(-1).rule,rule);
 }
});

test('missing request data and unresolved targets cannot fall back to the default pool',async()=>{
 for(const field of ['hostname','uri']){
  const r=await merge('both-standard',{[field]:''});
  unresolved(r.flow.after,field);
  assert.equal(r.flow.review,true);
  assert.equal(r.rollback_gate.verified,false);
 }
 const missing=await merge('both-missing-target');
 if(missing.forward_status!=='FAIL'){
  assert.equal(missing.flow.after.outcome,'UNRESOLVED_POOL');
  assert.equal(missing.flow.after.pool,shop+'_absent');
  assert.equal(missing.flow.review,true);
 }
 assert.notEqual(missing.status,'PASS');
});

test('altering the selected pool changes the destination even when client inputs are identical',async()=>{
 const original=cases.get('both-standard');
 const edited=original.replace('forward select pool '+shop,'forward select pool '+main);
 const first=await merge('both-standard');
 const second=await merge('both-standard',{},{change:edited});
 assert.deepEqual(first.flow.request,second.flow.request);
 assert.deepEqual(first.flow.after.rules_checked,second.flow.after.rules_checked);
 assert.notEqual(first.change_report.sha256.proposal,second.change_report.sha256.proposal);
 route(first.flow.after,shop,'shop');
 route(second.flow.after,main,'shop');
});

test('ambiguous URI normalization requires review instead of a literal match or a fallback',async()=>{
 for(const uri of ['/shop//cart','/shop/../help','/./shop','/shop%2Fcart','/shop\\cart']){
  const r=await merge('path-standard',{uri});
  unresolved(r.flow.after,uri);
  assert.equal(r.flow.status,'INDETERMINATE');
  assert.equal(r.rollback_gate.verified,false);
 }
});

test('malformed rules on a synthetic baseline cannot silently select any pool or claim a winning rule',async()=>{
 const standard=cases.get('path-standard');
 const inputs=[
  'path-best','path-all','path-no-strategy','path-unknown-strategy','path-no-http','path-server','path-client',
  'path-draft','path-wrong-controls','path-wrong-requires','path-no-controls','path-no-requires',
  'order-omitted','order-tie','order-partial','order-negative','order-overflow',
  'match-host-unknown','match-uri-unknown','match-path-unknown',
  'fields-no-values','fields-empty-values','fields-missing-type','fields-two-fields','fields-conflicting-ops',
  'fields-conflicting-case','fields-bad-host','fields-bad-path','rule-wrong-action',
  'rule-duplicate-action-id','rule-duplicate-actions','rule-duplicate-condition-id',
  'rule-action-empty','rule-action-no-pool','rule-condition-empty','rule-no-rules','rule-no-select'
 ].map(id=>[id,cases.get(id)]);
 inputs.push(['signed ordinal',standard.replace('ordinal 0','ordinal +1')],
  ['duplicate select',standard.replace('forward select','forward select select')],
  ['duplicate HTTP profile',standard.replace('/Common/http { }','/Common/http { } /Common/http { }')],
  ['unknown HTTP context',standard.replace('/Common/http { }','/Common/http { context unexpected }')],
  ['ambiguous status',standard.replace('controls { forwarding }','status { draft } controls { forwarding }')],
  ['unsupported earlier action',cases.get('order-fallback').replace('forward select','forward reset')],
  ['unsupported earlier condition',cases.get('order-fallback').replace('starts-with','invalid-op')]);
 for(const [id,text] of inputs){
  const r=await run({base:text,mode:3,change:'',flow:JSON.stringify(request)});
  unresolved(r.flow.before,id);
  assert.equal(r.flow.review,true,id);
 }
});

test('rule summaries truncate at 64 while still evaluating the final matching rule',async()=>{
 const original=cases.get('path-standard');
 const rule=original.split(' rules { ')[1].split(' } strategy ')[0];
 const many=Array.from({length:65},(_,i)=>rule.replace('shop { ordinal 0','r'+i+' { ordinal '+i)
  .replace('values { /shop }','values { /unmatched'+i+' }'));
 many.push(rule.replace('ordinal 0','ordinal 65'));
 const r=await run({mode:3,base:original.replace(rule,many.join(' ')),change:'',flow:JSON.stringify(request)});
 route(r.flow.before,shop,'shop');
 assert.equal(r.flow.before.rules_checked.length,64);
 assert.ok(r.flow.before.rules_checked.every(c=>!c.matched));
 assert.equal(r.flow.before.rules_truncated,true);
});

test('a supplied inverse must restore all objects, even when the HTTP trace returns to its original state',async()=>{
 const undo=['ltm virtual /Common/route91_vip','ltm policy '+policy,'ltm pool '+main,'ltm pool '+shop,
  'ltm node '+main+'_node','ltm node '+shop+'_node'].map(s=>'delete '+s);
 for(const complete of [true,false]){
  const script=undo.slice(0,complete?6:5).join('\n')+'\n';
  const r=await merge('both-standard',{},{mode:9,target:target+'\n'+script});
  assert.equal(r.change_report.sha256.rollback,sha(script));
  assert.equal(r.manual_rollback.matches_baseline,complete);
  assert.deepEqual(r.manual_rollback.residual_objects,complete?[]:['ltm node '+shop+'_node']);
  assert.equal(r.flow.rollback.matches_modeled_path,true);
  assert.deepEqual(r.flow.rollback.trace,r.flow.before);
  assert.equal(r.rollback_gate.verified,complete);
  if(!complete){
   assert.equal(r.status,'FAIL');
   assert.equal(r.rollback_gate.verified,false);
   assert.ok(r.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
  }
 }
});

test('a pre-existing service reroutes to the intended target and restores its prior route',async()=>{
 const original=read('../offline/examples/flow.conf');
 const attach=read('../offline/examples/flow.tmsh'),inverse=read('../offline/examples/flow-rollback.tmsh');
 const checkout=JSON.parse(read('../offline/examples/request.json'));
 const input={mode:8,base:original,change:attach,target:target+'\n'+inverse};
 const single=await run({...input,flow:JSON.stringify(checkout)});
 assert.equal(single.flow.before.pool,'/Common/web');
 assert.equal(single.flow.after.pool,'/Common/payments');
 assert.equal(single.flow.after.rule,'checkout');
 assert.equal(single.flow.pool_changed,true);
 assert.equal(single.flow.status,'CHANGED');
 assert.deepEqual(single.flow.rollback.trace,single.flow.before);
 assert.equal(single.manual_rollback.matches_baseline,true);
 // Route restoration is independent of the strict coverage gate.
 assert.equal(single.rollback_gate.verified,single.status==='PASS');
 const suite=JSON.stringify([
  {...checkout,id:'expected',expected_pool:'/Common/payments'},
  {...checkout,id:'mismatch',expected_pool:'/Common/web'},
  {...checkout,id:'unintended'},
  {...checkout,id:'fallback',uri:'/products',expected_pool:'/Common/web'}
 ]);
 const r=await run({...input,suite});
 assert.deepEqual(r.suite.cases.map(c=>[c.status,c.result,c.rollback]),[
  ['PASS','EXPECTED','RESTORED'],['FAIL','MISMATCH','RESTORED'],
  ['REVIEW','UNEXPECTED_POOL','RESTORED'],['PASS','EXPECTED','RESTORED']
 ]);
 assert.equal(r.suite.summary.unexpected_pools,1);
 assert.equal(r.suite.summary.rollback_restored,4);
 assert.equal(r.status,'FAIL');
 assert.equal(r.rollback_gate.verified,false);
 assert.ok(r.findings.some(f=>f.code==='TRAFFIC_REGRESSION'));
});
