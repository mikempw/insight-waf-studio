// Requests here run only in the offline WASM worker. Configuration acceptance,
// rule selection and observed TMM enforcement are three separate assertions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';
import {checkEnforcement} from './rc42-enforcement.mjs';
import {asmMatrix} from './rc30-asm-services.mjs';
import {wafExamples} from '../public/rc91-waf-examples.mjs';
import {guardExamples} from '../public/rc91-guard-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const cases=new Map([...wafExamples(),...guardExamples()].map(r=>[r.id,r.text]));
const families=['combined','separate','conditional','global'];
const target='17.5.1.6',base=modeledBaseline('asm,ltm');
const request={source:'192.0.2.25',destination:'198.51.100.97',port:80,
 protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop/cart'};
const main='/Common/waf91_main',shop='/Common/waf91_shop',guard='/Common/waf91_guard',front='/Common/waf91_front';
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
runInNewContext(read('../public/offline-worker.js'),ctx);

async function run(input,patch={}){
 ctx.result=null;
 const flow=patch===null?undefined:JSON.stringify({...request,...patch});
 await ctx.onmessage({data:{strict:true,target,mode:1,base,network:'',flow,...input}});
 const r=ctx.result;
 assert.ok(r&&!r.error,r?.error);
 assert.equal(r.native_verified,false);
 assert.ok(!r.applied);
 assert.equal(r.strict,true);
 if(r.mode==='merge'){
  assert.equal(r.change_report.sha256.baseline,sha(input.base??base));
  assert.equal(r.change_report.sha256.proposal,sha(input.change));
  if(r.status!=='PASS')assert.equal(r.rollback_gate.verified,false);
 }
 return r;
}
function example(id,patch={},extra={}){
 const change=cases.get(id);
 assert.ok(change,id);
 return run({change,...extra},{port:change.includes('.97:443')?443:80,...patch});
}
async function audit(text,patch={}){
 assert.ok(text);
 const r=await run({mode:3,base:text,change:''},{port:text.includes('.97:443')?443:80,...patch});
 return r.flow.before;
}
function diagnostic(trace,status,expected={}){
 const w=trace.waf;
 assert.ok(w);
 assert.equal(w.status,status);
 assert.equal(w.native_verified,false);
 assert.equal(w.enforcement_verified,false);
 assert.ok(w.reason.trim());
 assert.equal(typeof w.client_ssl,'boolean');
 for(const [key,value] of Object.entries(expected))assert.equal(w[key],value,key);
 if(status!=='SELECTED'){
  assert.equal(w.policy,null);
  assert.equal(w.blocking,null);
 }
 if(status==='UNRESOLVED'){
  assert.equal(w.candidate_pool,null);
  assert.equal(w.rule,null);
  assert.equal(w.ltm_policy,null);
 }
 return w;
}
function selected(trace,expected={}){
 return diagnostic(trace,'SELECTED',{policy:guard,ltm_policy:front,rule:'protect',blocking:true,
  client_ssl:false,candidate_pool:main,...expected});
}
function held(r){
 assert.equal(r.flow.status,'INDETERMINATE');
 assert.equal(r.flow.review,true);
 assert.equal(r.flow.after.outcome,'UNRESOLVED_POLICY');
 assert.equal(r.flow.after.pool,null);
 assert.equal(r.flow.after.rule,undefined);
 assert.deepEqual(r.flow.after.members,[]);
 assert.notEqual(r.status,'PASS');
 assert.equal(r.rollback_gate.verified,false);
}

test('historical RC.30 and RC.42 traffic distinguishes HTTP success from forwarding without binding these requests',()=>{
 const summary=trafficCoverage();
 const sample=JSON.parse(read('./rc30-asm-traffic.json'));
 assert.deepEqual(sample.samples,['GET 200 QATEST 200 BLOCKED GET 200 WAF_PASS']);
 assert.deepEqual(sample.originMethods,['GET','GET']);
 assert.equal(sample.proposalVerified,false);
 const asm=summary.records.find(r=>r.source==='test/rc30-asm-traffic.json');
 assert.deepEqual(asm.measurements,{forwardedGet:2,blockedQaTestWithHttp200:1});
 const staged=JSON.parse(read('./rc42-enforcement.json'));
 assert.equal(staged.proposalVerified,false);
 assert.deepEqual(checkEnforcement(staged.samples),{sample:'MATCHING_ENFORCEMENT',proposalVerified:false,deploymentEnabled:false});
 assert.deepEqual(summary.records.find(r=>r.source==='test/rc42-enforcement.json').measurements.phases,staged.samples);
 assert.ok(summary.binding.links.every(l=>!['test/rc30-asm-traffic.json','test/rc42-enforcement.json'].includes(l.fixtureFile)));
 assert.equal(summary.binding.completeBaselineAndChangeBindings,0);
 assert.equal(summary.binding.proposalVerified,false);
});

test('RC.30 accepted HTTP and HTTPS binding declarations are exercised with synthetic requests only',async()=>{
 const raw=read('./rc30-asm-services.json');
 assert.equal(sha(raw),'6915d3818178d9a80a29ee967a40af1dd0a99cdb17e5e46272af2adb09e01dbc');
 const {rows}=JSON.parse(raw);
 let count=0;
 for(const {module,text,index} of asmMatrix){
  if(module.endsWith('/declaration')||module.includes('/missing-'))continue;
  const [,state,mode,,transport]=module.split('/');
  assert.deepEqual(rows[index],{module,index,sha256:sha(text),exit:0,status:'ACCEPTED',codes:[]});
  const tls=transport==='https';
  const r=await run({change:text},{destination:'198.51.100.91',port:tls?443:80});
  held(r);
  if(state==='inactive')diagnostic(r.flow.after,'UNRESOLVED');
  else selected(r.flow.after,{ltm_policy:'/Common/qa_enforce',policy:'/Common/qa_guard',rule:'qa_default',
   candidate_pool:'/Common/qa_pool',blocking:mode==='enabled',client_ssl:tls});
  count++;
 }
 assert.equal(count,32);
});

test('the WAF trace cannot promote any fixed declaration or show a selected policy after failed validation',async()=>{
 assert.equal(cases.size,180);
 for(const [id,change] of cases){
  const original=await run({change},null);
  const r=await example(id);
  assert.equal(r.flow.before.outcome,'NO_MATCH');
  assert.equal(r.flow.before.waf,undefined);
  assert.equal(r.forward_status,original.forward_status,id);
  if(r.forward_status==='FAIL'){
   assert.equal(r.flow.status,'NOT_RUN',id);
   assert.equal(r.flow.after,null,id);
   continue;
  }
  const trace=r.flow.after;
  assert.ok(['SELECTED','NO_ACTION','UNRESOLVED','DISABLED'].includes(trace.waf?.status),id);
  diagnostic(trace,trace.waf.status);
  assert.equal(r.flow.review,true,id);
  assert.notEqual(r.status,'PASS',id);
  if(original.status==='PASS'){
   assert.equal(r.configuration_status,'PASS');
   assert.equal(r.flow.rollback.matches_modeled_path,true);
   assert.deepEqual(r.flow.rollback.trace,r.flow.before);
   assert.equal(r.flow.rollback.trace.waf,undefined);
   assert.ok(r.findings.some(f=>f.code==='FLOW_REVIEW'));
  }
 }
});

test('synthetic path selection distinguishes blocking mode, TLS, fallback and an unattached policy',async()=>{
 for(const family of families){
  const candidate_pool=['combined','separate'].includes(family)?shop:main;
  const standard=family+(family==='global'?'-standard':'-default-enable');
  const prefix=family+(family==='global'?'-':'-guard-');
  for(const key of ['standard','https','transparent','late-declaration']){
   const r=await example(key==='standard'?standard:prefix+key);
   held(r);
   selected(r.flow.after,{candidate_pool,blocking:key!=='transparent',client_ssl:key==='https'});
  }
  const miss=await example(standard,{uri:'/other'});
  held(miss);
  selected(miss.flow.after,{rule:family==='global'?'protect':'other'});
  const disabled=await example(family+(family==='global'?'-disable':'-except-shop'));
  held(disabled);
  diagnostic(disabled.flow.after,'DISABLED',{candidate_pool,ltm_policy:front,rule:'protect'});
  const detached=await example(prefix+'unattached');
  diagnostic(detached.flow.after,'NO_ACTION',{candidate_pool:family==='separate'?shop:main,ltm_policy:null,rule:null});
 }
});

test('synthetic host and path selection stay independent when different LTM policies own the actions',async()=>{
 for(const hostname of ['SHOP.EXAMPLE.INVALID','other.example.invalid']){
  for(const uri of ['/shop/cart','/other']){
   const hostHit=hostname.startsWith('SHOP'),pathHit=uri.startsWith('/shop');
   for(const family of ['combined','separate','conditional']){
    const r=await example(family+'-guard-by-host',{hostname,uri});
    held(r);
    const candidate_pool=(family==='combined'?hostHit:family==='separate'&&pathHit)?shop:main;
    selected(r.flow.after,{candidate_pool,rule:hostHit?'protect':'other'});
   }
  }
 }
 for(const id of ['combined-guard-forward-first','separate-guard-reverse-attachments']){
  const r=await example(id);
  selected(r.flow.after,{candidate_pool:shop});
 }
});

test('fallback can explicitly enable or disable ASM while retaining the default pool',async()=>{
 for(const family of ['combined','separate','conditional']){
  for(const variant of ['except-shop','default-disable','default-enable']){
   for(const hit of [true,false]){
    const r=await example(family+'-'+variant,{uri:hit?'/shop/cart':'/other'});
    held(r);
    const config={rule:hit?'protect':'other',candidate_pool:hit&&family!=='conditional'?shop:main};
    if(hit?variant==='except-shop':variant==='default-disable')
     diagnostic(r.flow.after,'DISABLED',{...config,ltm_policy:front});
    else selected(r.flow.after,config);
   }
  }
 }
});

test('synthetic rule order can hide a combined pool action, while a separate forwarding policy still evaluates',async()=>{
 for(const family of ['combined','separate','conditional']){
  const prefix=family+'-guard-';
  for(const key of ['tie','empty-conditions']){
   const trace=await audit(cases.get(prefix+key),{uri:'/outside'});
   diagnostic(trace,'UNRESOLVED');
  }
  const early=await audit(cases.get(prefix+'fallback-first'));
  selected(early,{rule:'other',candidate_pool:family==='separate'?shop:main});
  const normal=await audit(cases.get(prefix+'gap'));
  selected(normal,{candidate_pool:family==='conditional'?main:shop});
  const fallback=await audit(cases.get(prefix+'gap'),{uri:'/outside'});
  selected(fallback,{rule:'other'});
 }
});

test('missing declarations, malformed policies and unsupported contexts on synthetic baselines cannot infer protection',async()=>{
 for(const family of families){
  for(const key of ['inactive','missing-policy','missing-attachment','no-websecurity','https-no-websecurity',
   'no-http','https-no-http','no-filters','no-asm-control','requires-tcp','draft','best-match','all-match','conflicting-actions']){
   const trace=await audit(cases.get(family+'-'+key));
   diagnostic(trace,'UNRESOLVED');
  }
 }
 for(const id of ['combined-missing-pool','combined-https-missing-pool','separate-missing-pool',
  'separate-https-missing-pool','combined-no-forwarding-control']){
  diagnostic(await audit(cases.get(id),{uri:'/elsewhere'}),'UNRESOLVED');
 }
 const standard=cases.get('combined-default-enable');
 for(const [from,to] of [
  ['active policy-type','active inactive policy-type'],['blocking-mode enabled','blocking-mode unknown'],
  ['policy-type security','policy-type other'],['ordinal 0','ordinal -1'],['asm forwarding','asm asm'],
  ['asm enable','asm unexpected'],['1 { forward','0 { forward'],
  ['profiles {','profiles { /Common/http { }'],['/Common/http { }','/Common/http { context serverside }'],
  ['policies {','rules { /Common/custom } policies {'],
  ['policies {','policies { /Common/waf91_front { }']
 ]){
  const edited=standard.replace(from,to);
  assert.notEqual(edited,standard);
  diagnostic(await audit(edited),'UNRESOLVED');
 }
 const duplicate=await audit(standard.replace('policies {','policies none policies {'));
 assert.equal(duplicate.outcome,'AMBIGUOUS');
 assert.equal(duplicate.waf,undefined);
 const noMode=standard.replace('blocking-mode enabled ','');
 selected(await audit(noMode),{blocking:null,candidate_pool:shop});
});

test('missing or ambiguous request inputs never imply protection and query values do not leak into the trace',async()=>{
 for(const [id,patch] of [['combined-guard-by-host',{hostname:''}],['combined-default-enable',{uri:''}],
  ['combined-default-enable',{uri:'/shop/../other'}],['combined-default-enable',{uri:'/shop%2Fcart'}]]){
  diagnostic((await example(id,patch)).flow.after,'UNRESOLVED');
 }
 const marker='private-synthetic-marker';
 const r=await example('combined-default-enable',{uri:'/shop/cart?detail='+marker});
 selected(r.flow.after,{candidate_pool:shop});
 assert.equal(JSON.stringify(r).includes(marker),false);
 assert.equal(r.flow.request.query_supplied,true);
 assert.equal(r.flow.request.path,'/shop/cart');
});

test('an existing virtual can lose ASM selection without changing its default pool, then restore its prior trace',async()=>{
 const current=cases.get('combined-default-enable');
 const setting=cases.get('combined-guard-transparent').split('\n').find(s=>s.startsWith('asm policy '));
 const switched=await run({base:current,change:setting+'\n'});
 selected(switched.flow.before,{candidate_pool:shop});
 selected(switched.flow.after,{blocking:false,candidate_pool:shop});
 assert.deepEqual(switched.flow.changed_fields,['waf']);
 assert.equal(switched.flow.review,true);
 const change='modify ltm virtual /Common/waf91_vip policies none';
 const inverse='modify ltm virtual /Common/waf91_vip policies replace-all-with { /Common/waf91_front { } }';
 const restored=await run({base:current,mode:8,change,target:target+'\n'+inverse});
 selected(restored.flow.before,{candidate_pool:shop});
 diagnostic(restored.flow.after,'NO_ACTION',{candidate_pool:main,ltm_policy:null,rule:null});
 assert.equal(restored.flow.after.default_pool,restored.flow.before.default_pool);
 assert.ok(restored.flow.changed_fields.includes('waf'));
 assert.equal(restored.flow.rollback.matches_modeled_path,true);
 assert.deepEqual(restored.flow.rollback.trace,restored.flow.before);
 assert.equal(restored.manual_rollback.matches_baseline,true);
 assert.equal(restored.rollback_gate.verified,false);
 assert.equal(restored.status,'REVIEW');
});
