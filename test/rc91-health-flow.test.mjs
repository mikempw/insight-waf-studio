// The paired receipt covers declaration validation only. Every request,
// outage and assumed set of passing checks below is an offline diagnostic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {healthCases} from './rc91-health-cases.mjs';
import {quorumVectors} from '../public/rc91-quorum-vectors.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';

const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const raw=read('rc91-ve-matrix-health.json'),receipt=JSON.parse(raw),cases=healthCases();
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
runInNewContext(read('../public/offline-worker.js'),ctx);
const prefix='/Common/health91_',members=s=>Array.from(s,c=>prefix+c+':8080');
const request={source:'192.0.2.8',destination:'198.51.100.95',port:80,
 protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop'};
async function inspect(base,change='',flow=request){
 ctx.result=null;
 await ctx.onmessage({data:{base,change,network:'',mode:change?1:3,target:'17.5.1.6',
  strict:true,flow:JSON.stringify(flow)}});
 const r=ctx.result;
 assert.ok(r?.flow&&!r.error&&!r.applied,r?.error);
 assert.equal(r.native_verified,false);
 assert.equal(r.strict,true);
 if(change){
  assert.equal(r.change_report.sha256.baseline,sha(base));
  assert.equal(r.change_report.sha256.proposal,sha(change));
 }else{
  assert.equal(r.flow.status,'BASELINE');
  assert.equal(r.flow.after,null);
 }
 return r;
}

function expected(group,key){
 const http=group==='builtin'?'/Common/http':prefix+'http';
 const tcp=group==='builtin'?'/Common/tcp':prefix+'tcp';
 const first=group==='chain'?prefix+'child':http;
 const third=group==='chain'?http:group==='builtin'?'/Common/https':prefix+'other';
 const pair=[first,tcp],three=[...pair,third];
 return {
  standard:['AND',pair,2],opposite:['AND',[tcp,first],2],late:['AND',pair,2],
  single:['SINGLE',[first],1],one:['MIN',[first],1],
  any:['MIN',pair,1],every:['MIN',pair,2],majority:['MIN',three,2],all:['AND',three,3]
 }[key];
}

function verify(trace,id,accepted){
 const group=id.split('-')[0],key=id.slice(group.length+1);
 assert.equal(trace.virtual,prefix+'vip',id);
 assert.equal(trace.pool,prefix+'pool',id);
 assert.equal(trace.selected_member,undefined,id);
 const h=trace.health;
 for(const flag of ['health_verified','native_verified','traffic_verified'])assert.equal(h[flag],false,id);
 assert.ok(h.reason.trim(),id);
 const shape=expected(group,key);
 if(!shape){
  const status=key==='omit'?'OMITTED':key==='none'?'DISABLED':'UNRESOLVED';
  assert.equal(h.status,status,id);
  for(const field of ['required','tolerated_failures','failover','mode'])assert.equal(h[field],null,id);
  assert.deepEqual(h.monitors,[],id);
  assert.deepEqual(h.definitions,{},id);
  if(status==='UNRESOLVED')assert.ok(trace.warnings.includes(h.reason),id);
  if(key==='conjunction')assert.match(h.reason,/separated by spaces/);
  if(key==='bare')assert.match(h.reason,/Add of/);
  return h.status;
 }
 assert.equal(accepted,true,id);
 const [mode,monitors,required]=shape;
 assert.equal(h.status,'MODELED',id);
 assert.deepEqual([h.mode,h.monitors,h.required,h.tolerated_failures],
  [mode,monitors,required,monitors.length-required],id);
 assert.deepEqual(trace.priority.active_members,members('ab'),id);
 assert.deepEqual(trace.members.map(m=>m.priority_active),[true,true,false],id);
 const f=h.failover;
 assert.equal(f.status,'MODELED',id);
 assert.equal(f.failed_group,10,id);
 assert.deepEqual(f.down_members,members('ab'),id);
 assert.deepEqual(f.active_groups,[5],id);
 assert.deepEqual(f.active_members,members('c'),id);
 assert.equal(f.threshold_met,true,id);
 assert.equal(f.recovery_seconds,undefined,id);
 if(group==='builtin')assert.deepEqual(h.definitions,{},id);
 else{
  assert.deepEqual(h.definitions[prefix+'http'],{parent:'/Common/http',interval:5,timeout:16},id);
  if(group==='chain')assert.deepEqual(h.definitions[prefix+'child'],
   {parent:prefix+'http',interval:10,timeout:31},id);
 }
 return h.status;
}

test('all 91 exact declarations separate the modeled monitor rule from both validation-only observations',async()=>{
 assert.equal(sha(raw),'287d85562399e5ca931070fc12e2256c784c555b2b441654e78b1ae4aa100ffc');
 assert.equal(receipt.inputs,sha(JSON.stringify(cases.map(row=>row.sha256))));
 assert.deepEqual([receipt.part,receipt.version,receipt.build],['health','17.5.1.6','0.0.25']);
 assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
  [true,true,false,false]);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 assert.equal(receipt.reports.length,2);
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 const counts={};
 for(const {index,module,text} of cases){
  const id=module.slice('health/'.length),row=receipt.reports[0][index];
  const accepted=row[1]==='ACCEPTED';
  if(id.endsWith('-node'))assert.deepEqual(row,[1,'MCPD_REJECTED','01070588']);
  if(id.endsWith('-conjunction'))assert.deepEqual(row,[1,'MCPD_REJECTED','01070022']);
  if(id.endsWith('-bare'))assert.deepEqual(row,[1,'SYNTAX_REJECTED']);
  const trace=(await inspect(text)).flow.before;
  const key=(accepted?'accepted/':'rejected/')+verify(trace,id,accepted);
  counts[key]=(counts[key]??0)+1;
 }
 assert.deepEqual(counts,{
  'accepted/MODELED':26,'accepted/UNRESOLVED':25,'accepted/OMITTED':1,'accepted/DISABLED':1,
  'rejected/UNRESOLVED':38
 });
});

test('failed merges cannot inherit an audit trace or a healthy service verdict',async()=>{
 for(const [i,{modules}] of receipt.profiles.entries())for(const {index,module,text} of cases){
  const accepted=receipt.reports[i][index][1]==='ACCEPTED';
  const r=await inspect(modeledBaseline(modules),text);
  assert.equal(r.flow.before.outcome,'NO_MATCH',module);
  if(r.forward_status==='FAIL'){
   assert.equal(accepted,false,module);
   assert.equal(r.flow.status,'NOT_RUN',module);
   assert.equal(r.flow.after,null,module);
   assert.equal(r.rollback_gate.verified,false,module);
  }else{
   verify(r.flow.after,module.slice('health/'.length),accepted);
   if(!accepted)assert.notEqual(r.status,'PASS',module);
  }
 }
});

test('synthetic loss of a priority tier does not add healthy members or override a supplied outage',async()=>{
 const {text}=cases.find(r=>r.module==='health/builtin-any');
 const noBackup=text.replace('priority-group 5','priority-group 5 session user-disabled');
 const result=(await inspect(noBackup)).flow.before;
 assert.equal(result.health.failover.status,'NO_CANDIDATES');
 assert.deepEqual(result.health.failover.active_members,[]);
 assert.equal(result.health.failover.threshold_met,false);
 assert.deepEqual(result.priority.active_members,members('ab'));
 const minimum=text.replace('min-active-members 1','min-active-members 2');
 const short=(await inspect(minimum)).flow.before;
 assert.deepEqual(short.health.failover.active_members,members('c'));
 assert.equal(short.health.failover.threshold_met,false);
 const single=(await inspect(text,'',{...request,down:members('a')})).flow.before;
 assert.equal(single.health.failover,null);
 assert.deepEqual(single.resilience.priority_after.active_members,members('b'));
 assert.equal(single.resilience.status,'UNRESOLVED'); // No routes in the isolated example.
 const malformed=text.replace('priority-group 10','priority-group bad');
 const unknown=(await inspect(malformed)).flow.before;
 assert.equal(unknown.priority.status,'UNKNOWN');
 assert.equal(unknown.health.failover,null);
});

test('discarded TMSH controls separate malformed final checks from overwritten intermediate edits',async()=>{
 const vectors=quorumVectors(),paired=JSON.parse(read('rc91-ve-quorum.json'));
 assert.equal(paired.vectorDigest,sha(JSON.stringify(vectors)));
 assert.equal(paired.perProfile,29);
 assert.deepEqual(paired.profiles,['asm,ltm','apm,ltm']);
 assert.deepEqual(paired.reports[0],paired.reports[1]);
 assert.equal(paired.validationOnly,true);
 assert.equal(paired.rollbackVerified,false);
 for(const [i,{id,commands}] of vectors.entries()){
  const [name,outcome,code]=paired.reports[0][i];
  assert.equal(name,id);
  const change=commands.join('\n');
  ctx.result=null;
  await ctx.onmessage({data:{base:labBase,change,mode:7,target:'17.5.1.6',network:'',strict:true,
   flow:JSON.stringify({source:'192.0.2.17',destination:'198.51.100.101',port:80,protocol:'tcp'})}});
  const r=ctx.result;
  assert.equal(r.native_verified,false,id);
  assert.equal(r.applied,false,id);
  assert.equal(r.change_report.sha256.proposal,sha(change),id);
  if(['conjunction','bare','zero','excess'].includes(id)){
   if(id==='conjunction')assert.deepEqual([outcome,code],['MCPD_REJECTED','01070022:3']);
   else assert.deepEqual([outcome,code],['UNCLASSIFIED','5:SYNTAX']);
   assert.equal(r.flow.status,'NOT_RUN',id);
   assert.equal(r.flow.after,null,id);
   assert.equal(r.rollback_gate.verified,false,id);
   continue;
  }
  if(['missing','missing-list'].includes(id)){
   assert.equal(outcome,'MCPD_REJECTED',id);
   assert.notEqual(r.status,'PASS',id);
   if(r.flow.after)assert.equal(r.flow.after.health.status,'UNRESOLVED',id);
   continue;
  }
  assert.equal(outcome,'ACCEPTED',id);
  const h=r.flow.after.health;
  assert.equal(h.health_verified,false,id);
  assert.equal(h.traffic_verified,false,id);
  if(id.endsWith('-restore')||id.endsWith('-wrong')){
   // Both correct and wrong final settings were accepted, without
   // establishing recovery of a previously committed pool.
   assert.deepEqual(h.monitors,[id.endsWith('-restore')?'/Common/http':'/Common/tcp'],id);
   if(id.startsWith('two-')||id.startsWith('optional-'))assert.notEqual(r.status,'PASS',id);
  }else if(['default','repeated','mixed','duplicate'].includes(id)){
   assert.equal(h.status,'UNRESOLVED',id);
   assert.equal(h.failover,null,id);
  }else if(id==='none')assert.equal(h.status,'DISABLED');
  else{
   assert.equal(h.status,'MODELED',id);
   assert.equal(h.required,['one','single','any','strict-to-loose'].includes(id)?1:2,id);
   assert.equal(h.tolerated_failures,['majority','any','strict-to-loose'].includes(id)?1:0,id);
  }
 }
});

test('application probe limits explain the missing trace without disclosing request data',async()=>{
 const {text}=cases.find(r=>r.module==='health/custom-single');
 for(const [fields,explanation] of [
  ['recv "QA_HIDDEN" send "QA_QUERY"',/error response/],
  ['recv-disable "QA_HIDDEN"',/disable or reverse/],
  ['reverse enabled',/disable or reverse/],
  ['destination 192.0.2.61:8443',/endpoint/],
  ['transparent enabled',/endpoint/],
  ['manual-resume enabled',/rejoins/],
  ['up-interval 7',/rejoins/],
  ['time-until-up 10',/rejoins/]
 ]){
  const draft=text.replace('interval 5 timeout 16 }','interval 5 timeout 16 '+fields+' }');
  const {flow}=await inspect(draft);
  const {health}=flow.before;
  assert.equal(health.status,'UNRESOLVED',fields);
  assert.equal(health.health_verified,false);
  assert.equal(health.failover,null);
  assert.match(health.reason,explanation);
  assert.doesNotMatch(JSON.stringify(flow),/QA_HIDDEN|QA_QUERY/);
 }
});
