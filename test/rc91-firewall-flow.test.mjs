// Offline rule matching only. The archived traffic samples and verify-merge
// declarations are separate evidence, with no binding between those runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';
import {checkEnforcement} from './rc42-enforcement.mjs';
import {firewallMatrix} from './rc30-firewall-services.mjs';
import {afm35} from './rc35-afm.mjs';
import {cross} from './rc36-cross.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {firewallExamples} from '../public/rc91-firewall-examples.mjs';
import {filterExamples} from '../public/rc91-filter-examples.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=s=>createHash('sha256').update(s).digest('hex');
const target='17.5.1.6';
const base=modeledBaseline('afm,asm,gtm,ltm');
const examples=new Map([...firewallExamples(),...filterExamples()].map(({id,text})=>[id,text]));
const request={source:'192.0.2.8',destination:'198.51.100.98',port:80,protocol:'tcp',
 hostname:'shop.example.invalid',uri:'/shop/cart'};
const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.tx=structuredClone(v)};
runInNewContext(read('../public/offline-worker.js'),ctx);

async function run(input,flow){
 ctx.tx=null;
 await ctx.onmessage({data:{base,change:'',network:'',mode:1,strict:true,target,...input,
  flow:flow?JSON.stringify(flow):undefined}});
 const r=ctx.tx;
 assert.ok(r&&!r.error&&!r.applied,r?.error);
 assert.equal(r.native_verified,false);
 if(r.status!=='ERROR')assert.equal(r.strict,true);
 if(r.mode==='merge'){
  assert.equal(r.change_report.sha256.baseline,sha(input.base??base));
  assert.equal(r.change_report.sha256.proposal,sha(input.change));
 }
 return r;
}
function firewall(trace){
 const result=trace.firewall;
 assert.ok(result);
 assert.equal(result.native_verified,false);
 assert.equal(result.traffic_verified,false);
 assert.ok(trace.warnings.some(w=>/AFM provisioning/i.test(w)));
 return result;
}
function entry(trace,mode,status,expected={}){
 const matched=firewall(trace)[mode];
 assert.equal(matched.status,status);
 assert.ok(matched.reason.trim());
 for(const [k,v] of Object.entries(expected))assert.equal(matched[k],v,k);
 if(status!=='MATCH'){
  assert.equal(matched.action,null);
  assert.equal(matched.rule,null);
 }
 return matched;
}
function suppressed(trace,outcome){
 assert.equal(trace.outcome,outcome);
 assert.equal(trace.pool,null);
 assert.equal(trace.waf,undefined);
 assert.deepEqual(trace.members,[]);
}
function historical(name,digest,rows){
 const raw=read('./'+name+'.json');
 assert.equal(sha(raw),digest);
 const receipt=JSON.parse(raw);
 assert.equal(receipt.version,target);
 assert.equal(receipt.build,'0.0.25');
 assert.equal(receipt.mode,'verify-merge');
 assert.equal(receipt.proposalVerified,false);
 assert.equal(receipt.unchanged,true);
 assert.equal(modeledBaseline(receipt.provisioned.join(',')),base);
 assert.equal(receipt.rows.length,rows.length);
 for(const {text,index,module} of rows){
  const rejected=module.endsWith('/missing-policy');
  assert.deepEqual(receipt.rows[index],{index,module,sha256:sha(text),exit:rejected?1:0,
   status:rejected?'MCPD_REJECTED':'ACCEPTED',codes:rejected?['01070712']:[]});
 }
}

test('historical AFM probes capture the restricted-source change with no transfer to RC.91',()=>{
 const report=trafficCoverage();
 const capture=JSON.parse(read('./rc30-firewall-traffic.json'));
 for(const [key,n] of [['afm',3],['combined',2]]){
  const sample=capture[key];
  assert.deepEqual(sample.samples,[[n,n],[n,0],[n,n]]);
  assert.equal(sample.proposalVerified,false);
  assert.equal(sample.restored,true);
  const src=report.records.find(r=>r.source==='test/rc30-firewall-traffic.json'&&r.path===key);
  assert.deepEqual(src.measurements,{columns:['allowedSourceReplies','restrictedSourceReplies'],
   before:[n,n],enforced:[n,0],after:[n,n]});
 }
 const layered=JSON.parse(read('./rc42-enforcement.json'));
 assert.deepEqual(checkEnforcement(layered.samples),{sample:'MATCHING_ENFORCEMENT',proposalVerified:false,deploymentEnabled:false});
 assert.deepEqual(layered.samples.map(r=>[r.phase,r.restricted]),
  [['before',3],['staged',3],['enforced',0],['after',3]]);
 assert.ok(report.binding.links.every(l=>!['test/rc30-firewall-traffic.json','test/rc42-enforcement.json'].includes(l.fixtureFile)));
 assert.equal(report.binding.completeBaselineAndChangeBindings,0);
 assert.equal(report.binding.proposalVerified,false);
});

test('synthetic dual-stack traces replay the RC.30 and RC.35 AFM listener declarations',async()=>{
 historical('rc30-firewall-services','8267eafcf863dab3e279491a614a417d3c99f917e45b135360103fcb1d1a6b5e',firewallMatrix);
 historical('rc35-afm','b57c486d288efdddcf4e399a4228e945e1f9bce793af94d6b29622abd4eccc78',afm35);
 let accepted=0,missing=0;
 for(const {module,text} of [...firewallMatrix,...afm35]){
  const [,family,protocol,mode,type,order]=module.split('/');
  const v6=family==='ipv6';
  const q={source:v6?'2001:db8:3::7':'203.0.113.25',destination:v6?'2001:db8:1::24':'198.51.100.24',port:8443,protocol};
  const r=await run({change:text},q);
  assert.equal(r.flow.review,true);
  assert.equal(r.flow.status,'INDETERMINATE');
  assert.notEqual(r.status,'PASS');
  assert.equal(r.flow.before.firewall,undefined);
  const trace=r.flow.after;
  assert.equal(firewall(trace)[mode==='enforced'?'staged':'enforced'],null);
  if(order==='missing-policy'){
   assert.ok(r.findings.some(f=>f.code==='AFM_POLICY_REFERENCE'));
   entry(trace,mode,'UNRESOLVED');
   if(mode==='enforced')suppressed(trace,'UNRESOLVED_FIREWALL');
   else assert.equal(trace.pool,'/Common/qa_pool');
   missing++;
   continue;
  }
  entry(trace,mode,'MATCH',{policy:'/Common/qa_guard',rule_list:type==='list'?'/Common/qa_filter':null,
   rule:'qa_allow',action:'accept',checked:order==='drop-first'?2:1});
  assert.equal(trace.outcome,'POOL');
  assert.equal(trace.pool,'/Common/qa_pool');
  assert.ok(r.flow.changed_fields.includes('firewall'));
  assert.equal(r.flow.rollback.matches_modeled_path,true);
  assert.deepEqual(r.flow.rollback.trace,r.flow.before);
  assert.equal(r.flow.rollback.trace.firewall,undefined);
  accepted++;
 }
 assert.deepEqual([accepted,missing],[40,8]);
});

test('synthetic RC.36 requests inspect downstream ASM only when the enforced AFM action permits further evaluation',async()=>{
 historical('rc36-cross','2c4a448b15a2c13fd51db7b3d9d60feac3aef84da6bdffce446d96b51b1284ac',cross);
 assert.equal(cross.length,16);
 const flow={source:'203.0.113.25',destination:'198.51.100.91',port:443,protocol:'tcp',
  hostname:'shop.example.invalid',uri:'/shop/cart'};
 for(const {module,text} of cross){
  const [,blocking,,mode,type]=module.split('/');
  // The accept declaration is archived. The drop edit is synthetic only.
  for(const deny of [false,true]){
   const change=deny?text.replace('action accept ip-protocol tcp','action drop ip-protocol tcp'):text;
   if(deny)assert.notEqual(change,text);
   const r=await run({change},flow);
   const trace=r.flow.after;
   assert.equal(r.flow.review,true);
   entry(trace,mode,'MATCH',{policy:'/Common/qa_edge',rule_list:type==='list'?'/Common/qa_filter':null,
    rule:'qa_allow',action:deny?'drop':'accept'});
   if(deny&&mode==='enforced'){
    suppressed(trace,'AFM_DROP');
    continue;
   }
   assert.equal(trace.waf.status,'SELECTED');
   assert.equal(trace.waf.policy,'/Common/qa_guard');
   assert.equal(trace.waf.candidate_pool,'/Common/qa_pool');
   assert.equal(trace.waf.blocking,blocking==='enabled');
   assert.equal(trace.waf.enforcement_verified,false);
  }
 }
});

async function trace(text,patch={}){
 assert.ok(text);
 const q={...request,port:text.includes('.98:443')?443:80,...patch};
 const r=await run({mode:3,base:text},q);
 assert.equal(r.flow.status,'BASELINE');
 assert.equal(r.flow.review,true);
 assert.equal(r.flow.request.source_port,q.source_port);
 return r.flow.before;
}

test('168 configured firewall declarations cannot turn a trace into verified enforcement or overrule a failed merge',async()=>{
 assert.equal(examples.size,168);
 for(const [id,change] of examples){
  const original=await run({change});
  const r=await run({change},{...request,port:change.includes('.98:443')?443:80});
  assert.equal(r.forward_status,original.forward_status,id);
  assert.equal(r.flow.before.firewall,undefined);
  assert.equal(r.flow.review,true,id);
  assert.notEqual(r.status,'PASS',id);
  if(original.forward_status==='FAIL'){
   assert.equal(r.flow.status,'NOT_RUN');
   assert.equal(r.flow.after,null);
   continue;
  }
  assert.equal(r.flow.status,'INDETERMINATE');
  const after=r.flow.after;
  const result=firewall(after);
  assert.ok(r.flow.changed_fields.includes('firewall'));
  assert.ok(result.enforced||result.staged);
  if(!result.enforced||['accept','accept-decisively'].includes(result.enforced.action)){
   if(id.startsWith('waf-')){
    assert.equal(after.waf.status,'SELECTED',id);
    assert.equal(after.waf.enforcement_verified,false);
    assert.equal(after.waf.candidate_pool,'/Common/fw91_pool');
   }else assert.equal(after.pool,'/Common/fw91_pool',id);
  }else suppressed(after,({drop:'AFM_DROP',reject:'AFM_REJECT'})[result.enforced.action]??'UNRESOLVED_FIREWALL');
 }
});

test('staged matches and misses never suppress the pool, enforced actions protect the downstream WAF boundary',async()=>{
 for(const [variant,patch,rule,action,checked] of [
  ['standard',{},'clients','accept',1],['https',{},'clients','accept',1],
  ['decisive-ly',{},'clients','accept-decisively',1],
  ['decisive-ly',{source:'192.0.2.9'},'otherwise','drop',2],
  ['standard',{source:'192.0.2.9'},'otherwise','drop',2],
  ['reverse',{},'otherwise','drop',1],['drop',{},'clients','drop',1],['reject',{},'clients','reject',1],
  ['drop',{source:'192.0.2.9'},'otherwise','accept',2],
  ['udp',{},'otherwise','drop',2],['any',{},'clients','accept',1],['disabled',{},'otherwise','drop',2],
  ['enabled',{},'clients','accept',1],['port',{},'clients','accept',1],
  ['port-miss',{},'otherwise','drop',2],['destination',{},'clients','accept',1]
 ]){
  for(const group of ['enforced','staged','waf']){
   const t=await trace(examples.get(group+'-'+variant),patch);
   const staged=group==='staged';
   entry(t,staged?'staged':'enforced','MATCH',{policy:'/Common/fw91_filter',rule_list:null,rule,action,checked});
   if(!staged&&['drop','reject'].includes(action))suppressed(t,action==='drop'?'AFM_DROP':'AFM_REJECT');
   else if(group==='waf'){
    assert.equal(t.waf.policy,'/Common/fw91_guard');
    assert.equal(t.waf.client_ssl,variant==='https');
    assert.equal(t.waf.enforcement_verified,false);
   }else assert.equal(t.pool,'/Common/fw91_pool');
  }
 }
 for(const mode of ['staged','enforced']){
  const empty=await trace(examples.get(mode+'-no-fallback'),{source:'192.0.2.9'});
  entry(empty,mode,'NO_MATCH',{checked:1});
  if(mode==='staged')assert.equal(empty.pool,'/Common/fw91_pool');
  else suppressed(empty,'UNRESOLVED_FIREWALL');
 }
});

test('hypothetical rule traces distinguish both ends of a /31 even for shared-list declarations rejected on merge',async()=>{
 for(const key of ['standard','list','address-list','nested','subnet','two-sources','nested-subnet']){
  const listed=['list','nested','nested-subnet'].includes(key);
  for(const octet of [7,8,9,10]){
   const allowed=octet===8||octet===9&&['subnet','two-sources','nested-subnet'].includes(key);
   const t=await trace(examples.get('enforced-'+key),{source:'192.0.2.'+octet});
   entry(t,'enforced','MATCH',{action:allowed?'accept':'drop',checked:allowed?1:2,
    rule_list:listed?'/Common/fw91_list':null,rule:allowed?'clients':'otherwise'});
   if(allowed)assert.equal(t.pool,'/Common/fw91_pool');
   else suppressed(t,'AFM_DROP');
  }
 }
});

test('a staged action is independently visible alongside the enforced action',async()=>{
 for(const key of ['same','different','missing']){
  const t=await trace(examples.get('enforced-dual-'+key));
  entry(t,'enforced','MATCH',{policy:'/Common/fw91_filter',action:'accept'});
  if(key==='missing')entry(t,'staged','UNRESOLVED');
  else entry(t,'staged','MATCH',key==='same'?{policy:'/Common/fw91_filter',action:'accept'}:
   {policy:'/Common/fw91_trial',action:'drop'});
  assert.equal(t.pool,'/Common/fw91_pool');
 }
});

test('malformed, unresolved and inherited firewall settings withhold effective enforced routing',async()=>{
 for(const key of ['missing-policy','https-missing-policy','invalid-action','invalid-protocol','bad-address','decisive','decisive-words','noncanonical',
  'bad-prefix','invalid-port','missing-list','missing-address-list','nested-missing','nested-bad-prefix']){
  for(const mode of ['enforced','staged']){
   const t=await trace(examples.get(mode+'-'+key));
   entry(t,mode,'UNRESOLVED');
   if(mode==='enforced')suppressed(t,'UNRESOLVED_FIREWALL');
   else assert.equal(t.pool,'/Common/fw91_pool');
  }
 }
 const original=examples.get('enforced-standard');
 for(const text of [
  original.replace('clients {','otherwise {'),
  original.replace('action accept','action accept action drop'),
  original.replace('action accept','action accept status maybe'),
  'security firewall global-rules { fw-enforced-policy /Common/fw91_filter }\n'+original,
  'net route-domain /Common/0 { id 0 fw-enforced-policy /Common/fw91_filter }\n'+original
 ]){
  assert.notEqual(text,original);
  const t=await trace(text);
  entry(t,'enforced','UNRESOLVED');
  suppressed(t,'UNRESOLVED_FIREWALL');
 }
});

test('client source port is an independent gate and an omitted required value stays unresolved',async()=>{
 const text=examples.get('enforced-source-port');
 const absent=await trace(text);
 entry(absent,'enforced','UNRESOLVED');
 assert.match(absent.firewall.enforced.reason,/source port/i);
 suppressed(absent,'UNRESOLVED_FIREWALL');
 const outside=await trace(text,{source:'192.0.2.9'});
 entry(outside,'enforced','MATCH',{rule:'otherwise',action:'drop'});
 for(const source_port of [1,8079,8080,8081,65535]){
  const t=await trace(text,{source_port});
  entry(t,'enforced','MATCH',{action:source_port===8080?'accept':'drop'});
 }
 for(const source_port of [0,-1,1.5,65536,'8080',null,true]){
  const result=await run({mode:3,base:text},{...request,source_port});
  assert.equal(result.status,'ERROR');
  assert.equal(result.flow,undefined);
  assert.equal(result.findings[0].source,'flow');
  assert.equal(result.findings[0].code,'INPUT');
 }
});

test('synthetic port-list boundaries and scan limits cannot silently route an unsupported request',async()=>{
 const original=examples.get('enforced-source-port');
 const nested='security firewall port-list /Common/service_ports { ports { 8080-8082 8443 } }\n'+
  original.replace('ports { 8080 }','port-lists { /Common/service_ports }');
 for(const source_port of [8079,8080,8081,8082,8083,8443]){
  const hit=source_port>=8080&&source_port<=8082||source_port===8443;
  entry(await trace(nested,{source_port}),'enforced','MATCH',{action:hit?'accept':'drop'});
 }
 const tooMany=Array.from({length:129},(_,i)=>'r'+i+' { action drop ip-protocol tcp }').join(' ');
 const selectors=Array(1025).fill('192.0.2.8').join(' ');
 for(const text of [nested.replace('8080-8082','8082-8080'),
  original.replace('clients {',tooMany+' clients {'),original.replace('addresses { 192.0.2.8 }','addresses { '+selectors+' }')]){
  const t=await trace(text,{source_port:8080});
  entry(t,'enforced','UNRESOLVED');
  suppressed(t,'UNRESOLVED_FIREWALL');
 }
});

test('equivalent JSON and CSV suites preserve client ports and keep all AFM decisions under review',async()=>{
 const probes=[8080,7777,undefined].map((source_port,i)=>({
  id:'request'+i,source:request.source,source_port,destination:request.destination,port:80,protocol:'tcp'
 }));
 const csv=[Object.keys(probes[0]).join(','),...probes.map(r=>Object.values(r).join(','))].join('\r\n');
 let first;
 for(const suite of [JSON.stringify(probes),csv]){
  const result=await run({change:examples.get('enforced-source-port'),suite});
  assert.equal(result.status,'REVIEW');
  const {summary,cases}=result.suite;
  assert.equal(summary.review,3);
  assert.equal(summary.pass,0);
  assert.deepEqual(cases.map(r=>r.request.source_port),[8080,7777,undefined]);
  assert.deepEqual(cases.map(r=>r.after.outcome),['POOL','AFM_DROP','UNRESOLVED_FIREWALL']);
  assert.deepEqual(cases.map(r=>firewall(r.after).enforced.action),['accept','drop',null]);
  assert.ok(cases.every(r=>r.status==='REVIEW'&&r.result==='INDETERMINATE'));
  if(first)assert.deepEqual(cases,first);
  first=cases;
 }
});

test('detaching a staged policy changes only the comparison, and restoring either attachment restores its trace',async()=>{
 for(const mode of ['staged','enforced']){
  const current=examples.get(mode+'-standard');
  const edit='modify ltm virtual /Common/fw91_vip fw-'+mode+'-policy ';
  const change=edit+'none',undo=edit+'/Common/fw91_filter';
  const r=await run({base:current,mode:8,change,target:target+'\n'+undo},{...request,source:'192.0.2.9'});
  entry(r.flow.before,mode,'MATCH',{rule:'otherwise',action:'drop'});
  assert.equal(r.flow.after.firewall,undefined);
  assert.equal(r.flow.after.pool,'/Common/fw91_pool');
  if(mode==='staged')assert.deepEqual(r.flow.changed_fields,['firewall']);
  else suppressed(r.flow.before,'AFM_DROP');
  assert.equal(r.flow.rollback.matches_modeled_path,true);
  assert.deepEqual(r.flow.rollback.trace,r.flow.before);
  assert.equal(r.manual_rollback.matches_baseline,true);
  assert.ok(!r.findings.some(f=>f.code==='AFM_POLICY_REFERENCE'));
  assert.equal(r.flow.review,true);
  assert.notEqual(r.status,'PASS');
  assert.equal(r.rollback_gate.verified,false);
 }
});

test('only a genuinely missing policy gives a reference warning when the inverse reattaches a known policy',async()=>{
 for(const mode of ['enforced','staged']){
  const current=examples.get(mode+'-standard');
  const edit='modify ltm virtual /Common/fw91_vip fw-'+mode+'-policy ';
  const change=edit+'/Common/fw91_absent',undo=edit+'/Common/fw91_filter';
  const r=await run({base:current,mode:8,change,target:target+'\n'+undo},request);
  assert.deepEqual(r.findings.filter(f=>f.code==='AFM_POLICY_REFERENCE').map(f=>f.source),['candidate']);
  entry(r.flow.after,mode,'UNRESOLVED');
  if(mode==='enforced')suppressed(r.flow.after,'UNRESOLVED_FIREWALL');
  else assert.equal(r.flow.after.pool,'/Common/fw91_pool');
  assert.equal(r.flow.rollback.matches_modeled_path,true);
  assert.deepEqual(r.flow.rollback.trace,r.flow.before);
  assert.equal(r.manual_rollback.matches_baseline,true);
  assert.equal(r.rollback_gate.verified,false);
 }
});
