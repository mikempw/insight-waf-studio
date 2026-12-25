// Synthetic, configured paths only. A successful verify-merge on a VE
// cannot establish which listener TMM will select for a particular packet.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {selectionExamples} from '../public/rc91-selection-examples.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const examples=new Map(selectionExamples().map(r=>[r.id,r.text]));
const base=modeledBaseline('asm,ltm'),target='17.5.1.6',prefix='/Common/steer91_';
const query={source:'192.0.2.25',destination:'198.51.100.91',port:443,protocol:'tcp'};
const high={source:'192.0.2.210'},outside={source:'203.0.113.19'},udp={protocol:'udp'};
const blue={vlan:prefix+'blue'},green={vlan:prefix+'green'};
const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.result=structuredClone(value)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
async function trace(id,request={},options={}){
 const proposal=options.change??examples.get(id),baseline=options.base??base;
 assert.ok(proposal,id);
 const flow=request===null?undefined:JSON.stringify({...query,...request});
 const undo=options.undo;
 ctx.result=null;
 await ctx.onmessage({data:{mode:undo?9:1,strict:true,target:undo?target+'\n'+undo:target,
  network:'',base:baseline,change:proposal,flow}});
 const r=ctx.result;
 assert.ok(r&&!r.error,id);
 assert.equal(r.native_verified,false);
 assert.equal(r.strict,true);
 assert.equal(r.mode,'merge');
 assert.equal(r.target_version,target);
 const report=r.change_report;
 assert.equal(report.sha256.baseline,hash(baseline));
 assert.equal(report.sha256.proposal,hash(proposal));
 assert.equal(report.status,r.status);
 if(!flow)return r;
 const f=r.flow;
 for(const [key,value] of Object.entries(JSON.parse(flow)))assert.equal(f.request[key],value,id);
 assert.equal(report.traffic.flow,f.status);
 assert.equal(report.traffic.before,f.before.outcome);
 assert.equal(report.traffic.after,f.after?.outcome??null);
 assert.equal(report.traffic.rollback_matches,f.rollback?.matches_modeled_path??null);
 if(r.forward_status==='FAIL'){
  assert.equal(f.status,'NOT_RUN',id);
  assert.equal(f.after,null,id);
  assert.equal(f.rollback,undefined,id);
 }
 if(r.status==='PASS'){
  assert.equal(f.review,false,id);
  assert.equal(r.rollback_gate.verified,true,id);
  assert.equal(f.rollback.matches_modeled_path,true,id);
  assert.deepEqual(f.rollback.trace,f.before,id);
  assert.equal(report.sha256.rollback,hash(undo??r.generated_rollback.script));
 }else assert.equal(r.rollback_gate.verified,false,id);
 return r;
}

function selected(r,side,label){
 const f=r.flow;
 if(!side){
  assert.equal(f.after.outcome,'NO_MATCH',label);
  assert.equal(f.after.pool,null,label);
  assert.equal(f.review,true,label);
  assert.notEqual(r.status,'PASS',label);
  return;
 }
 assert.equal(f.after.outcome,'POOL',label);
 assert.equal(f.after.virtual,prefix+side+'_vip',label);
 assert.equal(f.after.pool,prefix+side+'_pool',label);
 assert.deepEqual(f.after.top_candidates,[f.after.virtual],label);
 assert.equal(f.after.unresolved_count,0);
 assert.deepEqual(f.after.members.map(({address,admin_disabled,member,port})=>({address,admin_disabled,member,port})),
  [{address:side==='a'?'192.0.2.81':'192.0.2.82',
  admin_disabled:false,member:prefix+side+':8443',port:8443}]);
}
function ambiguous(r,id){
 assert.equal(r.flow.status,'INDETERMINATE',id);
 assert.equal(r.flow.after.outcome,'AMBIGUOUS',id);
 assert.equal(r.flow.review,true,id);
 assert.equal(r.flow.after.virtual,null,id);
 assert.equal(r.flow.after.pool,null,id);
 assert.ok(r.flow.after.warnings.length,id);
 assert.notEqual(r.status,'PASS',id);
}

test('every fixed selection trace is bound to the original strict merge and cannot promote a hold',async()=>{
 assert.equal(examples.size,100);
 for(const id of examples.keys()){
  const original=await trace(id,null);
  const r=await trace(id,blue);
  assert.equal(r.forward_status,original.forward_status,id);
  assert.equal(r.flow.before.outcome,'NO_MATCH');
  if(original.status!=='PASS')assert.notEqual(r.status,'PASS',id);
  if(r.status==='PASS')assert.equal(r.generated_rollback.script,original.generated_rollback.script,id);
  if(r.flow.after?.outcome==='AMBIGUOUS')ambiguous(r,id);
 }
});

test('source specificity and disjoint ranges under two listener orders',async()=>{
 for(const [id,expected] of [
  ['source','baa'],['nested','ba-'],['nested-reversed','ab-'],['disjoint','ab-'],['rd-disjoint','ab-'],
  ['wild-port-source','baa'],['subnet-source','baa']
 ]){
  for(const [i,flow] of [{},high,outside].entries()){
   const r=await trace(id,flow);
   selected(r,expected[i]==='-'?null:expected[i],id);
   if(i===0)assert.equal(r.flow.after.match.source_prefix,25,id);
  }
 }
});

test('a route-domain suffix cannot hide host bits in a network source, even on separate ports',async()=>{
 const raw=readFileSync(new URL('./rc91-ve-matrix-selection.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'3612c3695c51eb9b9e82dfcd2fa6170a5510a3a2a6440698dcaf7f989668fc35');
 const receipt=JSON.parse(raw);
 assert.equal(receipt.inputs,hash(JSON.stringify([...examples.values()].map(hash))));
 const id='rd-single-host-bits',i=[...examples.keys()].indexOf(id);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 for(const report of receipt.reports)assert.deepEqual(report[i],[1,'MCPD_REJECTED','0107166e']);
 // The flow check must withhold selection even for the other service port.
 for(const q of [{},{port:8443},outside]){
  const r=await trace(id,q);
  assert.equal(r.forward_status,'FAIL');
  assert.ok(r.findings.some(f=>f.code==='SOURCE_HOST_BITS'&&f.level==='FAIL'));
  assert.equal(r.flow.status,'NOT_RUN');
  assert.equal(r.flow.after,null);
 }
});

test('a narrower source competing with an exact port remains a prediction requiring review',async()=>{
 const id='wild-port-source',declarations=examples.get(id).trimEnd().split('\n');
 const reversed=[...declarations.slice(0,-2),...declarations.slice(-2).reverse()].join('\n')+'\n';
 const original=await trace(id,null);
 assert.equal(original.status,'PASS');
 for(const change of [examples.get(id),reversed]){
  const r=await trace(id,{},{change});
  selected(r,'b');
  assert.equal(r.flow.after.match.exact_port,false);
  assert.equal(r.flow.after.match.source_prefix,25);
  assert.equal(r.flow.after.matching_listeners,2);
  assert.ok(r.flow.after.warnings.some(w=>/source.*exact.*port/i.test(w)));
  assert.equal(r.flow.review,true);
  assert.equal(r.flow.status,'INDETERMINATE');
  assert.equal(r.forward_status,'PASS');
  assert.equal(r.status,'REVIEW');
  assert.ok(r.findings.some(f=>f.code==='FLOW_REVIEW'));
  assert.equal(r.rollback_gate.verified,false);
 }
 // A broad source alone, a wildcard port alone, and a choice by exact port
 // at equal source specificity do not invoke this particular tie-break.
 for(const [key,q,side] of [[id,high,'a'],[id,{port:8443},'b'],['wild-port',{},'b']]){
  const r=await trace(key,q);
  selected(r,side);
  assert.equal(r.flow.review,false);
  assert.deepEqual(r.flow.after.warnings,[]);
 }
 // A clear proposed route cannot make the uncertain baseline authoritative.
 const moved=await trace(id,{},{
  base:base+examples.get(id),
  change:'ltm virtual /Common/steer91_b_vip { destination /Common/198.51.100.92:0 }\n'
 });
 selected(moved,'a');
 assert.equal(moved.flow.before.pool,prefix+'b_pool');
 assert.ok(moved.flow.before.warnings.some(w=>/source.*exact.*port/i.test(w)));
 assert.deepEqual(moved.flow.after.warnings,[]);
 assert.equal(moved.flow.status,'INDETERMINATE');
 assert.equal(moved.flow.review,true);
 assert.equal(moved.status,'REVIEW');
});

test('port, address, wildcard and protocol selection use the requested endpoint',async()=>{
 for(const [id,request,side] of [
  ['port',{},'a'],['port',{port:8443},'b'],['port',{port:80},null],
  ['address',{destination:'198.51.100.92'},'b'],['protocol',udp,'b'],['protocol',{},'a'],
  ['protocol',{protocol:'sctp'},null],['https-split',{},'b'],['https-split',{port:8443},'a'],
  ['wild-port',{port:8080},'a'],['wild-port',{},'b'],['wild-port-source',{...high,port:8443},null],
  ['wild-address',{},'b'],['wild-address',{destination:'203.0.113.3'},'a'],
  ['wild-address-port',{destination:'203.0.113.3',port:8080},'a'],
  ['subnet',{destination:'198.51.100.92'},'a'],['subnet',{destination:'198.51.101.92'},null]
 ])selected(await trace(id,request),side,id);
});

test('include, exclude, split-source and protocol filters respect the ingress VLAN',async()=>{
 for(const [id,first,second] of [
  ['vlan-+b-+g-same','a','b'],['vlan-+b--b-same','a','b'],
  ['vlan--bg-+bg-same','b','b'],['vlan-include-port','b',null]
 ]){
  selected(await trace(id,blue),first,id);
  selected(await trace(id,green),second,id);
  const missing=await trace(id);
  ambiguous(missing,id);
  assert.ok(missing.flow.after.unresolved_count>0);
 }
 for(const ingress of [blue,green]){
  selected(await trace('vlan-+bg-+gb-split',ingress),'a');
  selected(await trace('vlan-+bg-+gb-split',{...ingress,...high}),'b');
  selected(await trace('vlan-+bg-+gb-split',{...ingress,...outside}),null);
  selected(await trace('vlan-+bg-+gb-protocol',ingress),'a');
  selected(await trace('vlan-+bg-+gb-protocol',{...ingress,...udp}),'b');
 }
});

test('all 64 VLAN combinations filter the candidates before comparing source specificity',async()=>{
 // Each pair lists eligible sides for blue and green. A question mark
 // indicates that the first listener omitted its VLAN enable/disable flag.
 const scopes={
  '+b-+b':['ab',''], '+b-+g':['a','b'], '+b-+bg':['ab','b'], '+bg-+gb':['ab','ab'],
  '+b--b':['a','b'], '+b--g':['ab',''], '+bg--b':['a','ab'], '-b--g':['b','a'],
  '-b--b':['','ab'], '-bg-+bg':['b','b'], '+g--bg':['','a'],
  'all-+b':['ab','a'], 'all--b':['a','ab'], '?b-+b':['?b','?'],
  '?b-+g':['?','?b'], '?b--b':['?','?b']
 };
 const variants={
  same:['ab','ab','ab',''], nested:['ab','a','',''], split:['a','b','',''], protocol:['a','a','a','b']
 };
 const visited=new Set();
 for(const [filter,allowed] of Object.entries(scopes))for(const [variant,matching] of Object.entries(variants)){
  const id='vlan-'+filter+'-'+variant;
  visited.add(id);
  for(const [v,ingress] of [blue,green].entries())for(const [i,request] of [{},high,outside,udp].entries()){
   const r=await trace(id,{...ingress,...request});
   if(r.forward_status==='FAIL')continue; // A failed merge has no proposed trace.
   const options=[...matching[i]].filter(side=>allowed[v].includes(side));
   if((allowed[v].includes('?')&&matching[i].includes('a'))||(options.length===2&&variant==='same'))
    ambiguous(r,id);
   else selected(r,options.at(-1),id);
  }
 }
 assert.equal(visited.size,64);
});

test('ties, ambiguous filters and a disabled best match cannot silently route to a fallback',async()=>{
 for(const id of ['same','disabled','same-source','explicit-default','https-alias','full-mask','vlan-+b-+b-same']){
  const r=await trace(id,blue);
  assert.equal(r.forward_status,'FAIL',id);
 }
 for(const id of ['protocol-any','protocol-implicit','duplicate-wild-address','duplicate-subnet']){
  const r=await trace(id);
  if(r.forward_status==='FAIL')continue;
  ambiguous(r,id);
  assert.equal(r.flow.after.top_candidates.length,2);
 }
 for(const id of ['prefix-overflow','vlan-implicit-port']){
  const r=await trace(id,blue);
  if(r.forward_status!=='FAIL')ambiguous(r,id);
 }
 const change=examples.get('wild-port').replace(/ }\n$/,' disabled }\n');
 const disabled=await trace('wild-port',{},{change});
 assert.equal(disabled.flow.status,'INDETERMINATE');
 assert.equal(disabled.flow.after.outcome,'DISABLED');
 assert.equal(disabled.flow.after.virtual,prefix+'b_vip');
 assert.equal(disabled.flow.after.pool,null);
 assert.equal(disabled.flow.review,true);
});

test('the worker distinguishes a reroute, a lost route and a failed merge against a populated baseline',async()=>{
 const populated=base+examples.get('port');
 const edit=fields=>trace('port',{},{base:populated,change:'ltm virtual '+prefix+'a_vip { '+fields+' }\n'});
 const rerouted=await edit('pool '+prefix+'b_pool');
 assert.equal(rerouted.status,'PASS');
 assert.equal(rerouted.flow.before.pool,prefix+'a_pool');
 assert.equal(rerouted.flow.after.pool,prefix+'b_pool');
 assert.equal(rerouted.flow.pool_changed,true);
 assert.equal(rerouted.flow.status,'CHANGED');
 assert.ok(rerouted.flow.changed_fields.includes('members'));
 assert.equal(rerouted.flow.rollback.trace.pool,prefix+'a_pool');
 const lost=await edit('destination /Common/198.51.100.90:443');
 assert.equal(lost.flow.before.outcome,'POOL');
 selected(lost,null);
 assert.equal(lost.change_report.decision,'BLOCK');
 assert.ok(lost.change_report.factors.some(f=>f.code==='PATH_LOSS'));
 const invalid=await edit('destination /Common/198.51.100.91:8443');
 assert.equal(invalid.flow.before.pool,prefix+'a_pool');
 assert.equal(invalid.forward_status,'FAIL');
 assert.equal(invalid.flow.after,null);
});

test('a supplied rollback must restore the full baseline even when the chosen path is restored',async()=>{
 const original=await trace('port');
 const undo=original.generated_rollback.script;
 const supplied=await trace('port',{},{undo});
 assert.equal(supplied.rollback_gate.source,'supplied');
 assert.equal(supplied.manual_rollback.matches_baseline,true);
 const incomplete=undo.replace('delete ltm node '+prefix+'b\n','');
 const bad=await trace('port',{},{undo:incomplete});
 assert.equal(bad.status,'FAIL');
 assert.equal(bad.flow.rollback.matches_modeled_path,true);
 assert.equal(bad.rollback_gate.verified,false);
 assert.deepEqual(bad.manual_rollback.residual_objects,['ltm node '+prefix+'b']);
});

test('paired nested-source merges preserve an impact review and never establish TMM precedence',async()=>{
 const receipt=JSON.parse(readFileSync(new URL('./rc91-ve-matrix-selection.json',import.meta.url)));
 const modeled=[6,7,8,37,45,49,57,61,65,69,81,85];
 const masks=[16,17,19,21],blocked=[...masks,24,25,64,93,97];
 for(const [n,{modules}] of receipt.profiles.entries()){
  const base=modeledBaseline(modules);
  for(const i of [...modeled,...blocked]){
   const id=[...examples.keys()][i];
   assert.deepEqual(receipt.reports[n][i],[0,'ACCEPTED'],id);
   const r=await trace(id,null,{base});
   assert.equal(r.status,'PASS',id);
   assert.equal(r.rollback_gate.verified,true,id);
   assert.equal(r.generated_rollback.matches_baseline,true,id);
   if(blocked.includes(i)){
    const risk=masks.includes(i)?'LISTENER_MASK':'LISTENER_OVERLAP';
    assert.equal(r.change_report.decision,'BLOCK',id);
    assert.ok(r.change_report.factors.some(f=>f.code===risk&&f.points===80),id);
    const request=await trace(id,{},{base});
    assert.equal(request.change_report.decision,'BLOCK',id);
    assert.equal(request.native_verified,false,id);
    continue;
   }
   assert.equal(r.change_report.decision,'REVIEW',id);
   assert.ok(r.change_report.factors.some(f=>f.code==='LISTENER_OVERLAP'&&f.points===30),id);
   const noIngress=await trace(id,{},{base});
   if(id.startsWith('vlan-'))ambiguous(noIngress,id);
   else{
    assert.equal(noIngress.flow.after.match.source_prefix,25,id);
    assert.equal(noIngress.flow.after.matching_listeners,2,id);
    assert.ok(noIngress.flow.after.warnings.some(w=>w.includes('Verify TMM selection')),id);
    assert.equal(noIngress.status,'REVIEW',id);
    assert.equal(noIngress.rollback_gate.verified,false,id);
   }
  }
 }
});
