// Configuration validation, historical HTTP observations and synthetic
// outages exercise different contracts. None confers a live health verdict.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {poolCases} from './rc29-service.mjs';
import {networkCases,dualUndo} from './rc29-network.mjs';
import {priority,priority6} from './rc32-live.mjs';
import {change,undo} from './rc49-service.mjs';
import {services} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';
import {priorityExamples} from '../public/rc91-priority-examples.mjs';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
function receipt(name,pin){
 const raw=read('./'+name+'.json');
 assert.equal(sha(raw),pin);
 return JSON.parse(raw);
}
const target='17.5.1.6';
const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
const request={source:'192.0.2.25',destination:'198.51.100.95',port:80,protocol:'tcp'};
const examples=new Map(priorityExamples().map(({id,text})=>[id,text]));
const members=letters=>Array.from(letters,k=>'/Common/tier91_'+k+':8080');
const qaMembers=letters=>Array.from(letters,k=>'/Common/qa_backend_'+k+':8443');
const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.result=structuredClone(value)};
runInNewContext(read('../public/offline-worker.js'),ctx);

async function inspect(input){
 ctx.result=null;
 await ctx.onmessage({data:{base,change:'',network:'',target,strict:true,...input}});
 assert.ok(ctx.result&&!ctx.result.error,ctx.result?.error);
 assert.equal(ctx.result.native_verified,false);
 return ctx.result;
}
async function verify(proposal,flow=request,options={}){
 const r=await inspect({mode:1,change:proposal,flow:JSON.stringify(flow),...options});
 assert.equal(r.change_report.sha256.proposal,sha(proposal));
 assert.equal(r.change_report.sha256.baseline,sha(options.base??base));
 return r;
}
async function outage(text,down='',flow=request){
 const job={operation:'resilience',base:text,down,flow:JSON.stringify(flow)};
 const r=await inspect({mode:11,base:JSON.stringify(job)});
 assert.equal(r.operation,'resilience');
 return r;
}
function group(p,min,activeGroups,activeMembers){
 assert.equal(p.status,min?'MODELED':'DISABLED');
 assert.equal(p.native_verified,false);
 assert.equal(p.min_active_members,min);
 assert.deepEqual(p.active_groups,activeGroups);
 assert.deepEqual(p.active_members,activeMembers);
 assert.equal(p.active_count,activeMembers.length);
 assert.equal(p.threshold_met,min?activeMembers.length>=min:null);
 assert.ok(p.assumption.trim());
}
function checkTrace(trace,min,groups,active){
 group(trace.priority,min,groups,active);
 for(const member of trace.members){
  assert.equal(member.priority_active,active.includes(member.member));
  if(member.admin_disabled)assert.equal(member.priority_active,false);
 }
}
function labFlow(id){
 const v6=id.startsWith('v6');
 return {source:v6?'2001:db8:77::4':'198.18.77.4',destination:v6?'2001:db8:77::3':'198.18.77.3',
  port:id.endsWith('tls')?443:80,protocol:'tcp',vlan:'/Common/qa_client'};
}

test('paired RC.91 validation-only command suites model the priority edit and both inverse paths',async()=>{
 const {pair}=receipt('rc91-ve-priority','f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131');
 const batches=[services(),inverses()];
 assert.deepEqual(pair.suites,batches.map(rows=>sha(JSON.stringify(rows.map(r=>r.commands)))));
 assert.deepEqual(pair.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 assert.deepEqual([pair.validationOnly,pair.unchanged,pair.rollbackVerified,pair.deploymentEnabled],[true,true,false,false]);
 assert.equal(pair.batches,2*batches.flat().length);
 for(const {id,stage,commands} of batches.flat()){
  const r=await verify(commands.join('\n'),labFlow(id),{mode:7});
  assert.equal(r.forward_status,'PASS',id+'/'+stage);
  assert.equal(r.flow.before.outcome,'NO_MATCH');
  if(stage.endsWith('-cleanup')){
   assert.equal(r.flow.after.outcome,'NO_MATCH');
   assert.deepEqual(r.changes,[]);
   assert.equal(r.rollback_gate.verified,false);
   continue;
  }
  const raised=stage==='edit'||stage==='post';
  assert.equal(r.flow.after.outcome,'POOL');
  checkTrace(r.flow.after,1,[raised?15:10],qaMembers(raised?'b':'a'));
  assert.deepEqual(r.flow.after.members.map(m=>m.priority_group),[10,raised?15:5]);
  assert.equal(r.generated_rollback.script,dualUndo.join('\n')+'\n');
  assert.equal(r.rollback_gate.verified,true);
  assert.deepEqual(r.flow.rollback.trace,r.flow.before);
 }
});

test('RC.29 verify-merge bounds preserve accepted but unattainable thresholds and reject overflow',async()=>{
 const observed=receipt('rc29-pools','0b8afd2c42259d62b3439352098d41178adea608316dc1e31484d808ecb42ce4');
 const inputs=poolCases.filter(r=>r.module.startsWith('pool/min-active-members/'));
 assert.equal(inputs.length,13);
 const both=['/Common/qa_a:8443','/Common/qa_b:8443'];
 for(const {text,module} of inputs){
  const n=Number(module.split('/').at(-1));
  const row=observed.rows.find(r=>r.module===module);
  assert.equal(row.sha256,sha(text));
  const r=await verify(text,{...request,destination:'198.51.100.91',port:443});
  if(n<0||n>4294967295){
   assert.equal(row.status,'INPUT_REJECTED');
   assert.equal(r.status,'FAIL');
   assert.equal(r.flow.after,null);
   continue;
  }
  assert.equal(row.status,'ACCEPTED');
  checkTrace(r.flow.after,n,n===0?null:n===1?[10]:[10,5],n===1?both.slice(0,1):both);
  if(n>2){
   assert.equal(r.status,'REVIEW');
   assert.equal(r.rollback_gate.verified,false);
   assert.ok(r.findings.some(f=>f.code==='POOL_PRIORITY_CAPACITY'));
  }
 }
});

test('RC.29 accepted administrative controls can still leave no enabled candidates',async()=>{
 const network=receipt('rc29-network','bf66a798577355d619e2b81980c372593133b2d89c059ceee429755bb89bc4a5');
 const flow={source:'198.18.77.5',destination:'198.18.77.4',port:443,protocol:'tcp',vlan:'/Common/qa_isolated'};
 for(const [name,enabled] of [['complete','ab'],['oneDisabled','b'],['allDisabled','']]){
  const {text}=networkCases.find(c=>c.module===name);
  const row=network.rows.find(r=>r.module===name);
  assert.equal(sha(text),row.sha256);
  assert.equal(row.status,'ACCEPTED');
  const r=await verify(text,flow);
  assert.equal(r.flow.after.outcome,enabled?'POOL':'NO_CANDIDATES');
  checkTrace(r.flow.after,0,null,qaMembers(enabled));
  if(!enabled)assert.equal(r.rollback_gate.verified,false);
 }
});

// The summaries retain measured rounds, not a signed baseline or exact
// request tuple. Compare settled patterns only, preserving failed samples.
const history=trafficCoverage();
const historical=(source,path)=>history.records.find(r=>r.source==='test/'+source+'.json'&&r.path===path).measurements;
function sample(trace,n){
 const [name]=trace.priority.active_members;
 assert.equal(trace.priority.active_count,1);
 const origin=new Map(qaMembers('ab').map((member,i)=>[member,'AB'[i]])).get(name);
 assert.ok(origin);
 return {[origin]:n};
}
test('historical priority cutover and recovery agree with the modeled edit, distinct from HTTP health',async()=>{
 const initial=base+
  'ltm node /Common/qa_backend_a { address 198.18.78.4 }\n'+
  'ltm node /Common/qa_backend_b { address 198.18.78.5 }\n'+
  'ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { address 198.18.78.4 priority-group 10 } /Common/qa_backend_b:8443 { address 198.18.78.5 priority-group 5 } } min-active-members 1 monitor /Common/http }\n'+
  'ltm virtual /Common/qa_vip { destination /Common/198.18.77.3:80 ip-protocol tcp pool /Common/qa_origin profiles { /Common/tcp { } /Common/http { } } }\n';
 const r=await verify(change,labFlow('v4-http'),{mode:7,base:initial});
 assert.equal(r.status,'PASS');
 assert.equal(r.generated_rollback.script,undo+'\n');
 assert.equal(r.flow.status,'CHANGED');
 assert.equal(r.flow.pool_changed,false);
 assert.ok(r.flow.changed_fields.includes('priority'));
 checkTrace(r.flow.before,1,[10],qaMembers('a'));
 checkTrace(r.flow.after,1,[15],qaMembers('b'));
 assert.deepEqual(r.flow.rollback.trace,r.flow.before);
 const traces=[r.flow.before,r.flow.after,r.flow.rollback.trace];
 const good=historical('rc49-traffic','0').rounds;
 for(const [i,phase] of ['BEFORE','CHANGED','REVERTED'].entries())
  assert.deepEqual(good[phase].slice(-2),Array(2).fill(sample(traces[i],8)));
 const settled=traces.map(t=>sample(t,16));
 for(const [name,path] of [['rc50-live','single.0'],['rc52-live','sessions.2']]){
  const {probes}=historical(name,path);
  assert.deepEqual([probes.baseline,probes.changed,probes.restored],settled);
 }
 const ha=historical('rc51-live','steps').probes;
 assert.deepEqual([ha.before,ha.changed,ha.restored],settled);
 assert.deepEqual(historical('rc49-traffic','1').rounds.CHANGED,[{X:8},{X:8}]);
 assert.deepEqual(historical('rc50-live','single.1').probes.changed,{X:16});
 assert.equal(history.binding.completeBaselineAndChangeBindings,0);
 // A stale inverse restores the apparent winner but loses B's prior tier.
 const drifted=initial.replace('priority-group 5','priority-group 7');
 const stale=await verify(change,labFlow('v4-http'),{mode:8,base:drifted,target:target+'\n'+undo});
 checkTrace(stale.flow.before,1,[10],qaMembers('a'));
 checkTrace(stale.flow.rollback.trace,1,[10],qaMembers('a'));
 assert.equal(stale.flow.rollback.matches_modeled_path,false);
 assert.equal(stale.manual_rollback.matches_baseline,false);
 assert.equal(stale.rollback_gate.verified,false);
 assert.equal(stale.status,'FAIL');
});

test('RC.32 historical IPv4/IPv6 outage patterns do not imply instantaneous monitor convergence',async()=>{
 for(const [family,commands,id] of [['ipv4',priority,'v4-http'],['ipv6',priority6,'v6-http']]){
  const flow=labFlow(id);
  const configured=await verify(commands.join('\n'),flow,{mode:7});
  checkTrace(configured.flow.after,1,[10],qaMembers('a'));
  const {rounds}=historical('rc32-traffic',family);
  assert.deepEqual(rounds[0],sample(configured.flow.after,8));
  // Reconstruct just the two tiers and listener for an isolated fault.
  // The traffic summary has no captured baseline or failure duration.
  const ips=family==='ipv4'?['198.18.78.4','198.18.78.5']:['2001:db8:78::4','2001:db8:78::5'];
  const minimal=base+'ltm pool /Common/qa_origin { min-active-members 1 members { '+
   qaMembers('ab').map((name,i)=>name+' { address '+ips[i]+' priority-group '+[10,5][i]+' }').join(' ')+
   ' } }\nltm virtual /Common/qa_vip { destination /Common/'+flow.destination+
   (family==='ipv4'?':80':'.80')+' ip-protocol tcp pool /Common/qa_origin }\n';
  const down=await outage(minimal,qaMembers('a')[0],flow);
  group(down.priority_before,1,[10],qaMembers('a'));
  group(down.priority_after,1,[5],qaMembers('b'));
  assert.deepEqual(rounds[1],sample({priority:down.priority_after},8));
  assert.deepEqual(rounds.at(-1),rounds[0]);
 }
 assert.deepEqual(historical('rc32-traffic','ipv6Initial').rounds.at(-1),{A:6,B:2});
 assert.deepEqual(historical('rc32-traffic','ipv6').currentPriority,[5,5,10,10]);
});

// Synthetic model checks. The simulated outages below are not measurements.
test('a threshold-only edit is visible even if the same tied tier remains active',async()=>{
 const options={mode:7,base:base+examples.get('minimum-2')};
 const command='modify ltm pool /Common/tier91_pool min-active-members ';
 for(const n of [1,3,4]){
  const r=await verify(command+n,request,options);
  checkTrace(r.flow.before,2,[10],members('ab'));
  checkTrace(r.flow.after,n,n===1?[10]:[10,5],members(n===1?'ab':'abc'));
  assert.ok(r.flow.changed_fields.includes('priority'));
  assert.equal(r.flow.changed_fields.includes('members'),n!==1);
  if(n===4){
   assert.equal(r.status,'REVIEW');
   assert.equal(r.flow.status,'INDETERMINATE');
   assert.equal(r.rollback_gate.verified,false);
  }else{
   assert.equal(r.flow.status,'CHANGED');
   assert.equal(r.generated_rollback.script,command+'2\n');
   assert.deepEqual(r.flow.rollback.trace,r.flow.before);
   assert.equal(r.rollback_gate.verified,true);
  }
 }
});

test('descending groups activate whole tied tiers, including group zero, in declaration order',async()=>{
 for(const [id,min,groups,active] of [
  ['minimum-0',0,null,'abc'],['minimum-1',1,[10],'ab'],['minimum-2',2,[10],'ab'],
  ['minimum-3',3,[10,5],'abc'],['minimum-4',4,[10,5],'abc'],
  ['descending-omitted',0,null,'abc'],['descending-1',1,[15],'a'],
  ['descending-2',2,[15,10],'ab'],['descending-3',3,[15,10,5],'abc'],
  ['default-1',1,[0],'abc'],['zero-2',2,[0],'abc'],['mixed-1',1,[10],'a'],
  ['mixed-2',2,[10,0],'abc'],['priority-0',1,[10],'b']
 ]){
  const result=await outage(examples.get(id));
  checkTrace(result.trace,min,groups,members(active));
  assert.deepEqual(result.priority_before,result.priority_after);
  assert.equal(result.eligible_before,3);
  assert.equal(result.eligible_after,3);
 }
});

test('administrative exclusion at the member or parent takes precedence over priority',async()=>{
 for(const setting of ['disabled','down','forced']){
  for(const [level,min,groups,eligible,active] of [
   ['parent',1,[10],'bc','b'],['override',1,[10],'bc','b'],['top',1,[5],'c','c'],
   ['partial',2,[10,5],'bc','bc'],['all',1,[],'','']
  ]){
   const r=await outage(examples.get(level+'-'+setting));
   assert.equal(r.eligible_before,eligible.length);
   assert.equal(r.eligible_after,eligible.length);
   assert.deepEqual(r.members.filter(m=>m.eligible_before).map(m=>m.member),members(eligible));
   checkTrace(r.trace,min,groups,members(active));
   if(!eligible)assert.equal(r.status,'FAIL');
  }
 }
});

test('outages recalculate active tiers independently of administrative eligibility',async()=>{
 for(const [id,down,before,groups,after] of [
  ['minimum-1','a','ab',[10],'b'],['minimum-1','ab','ab',[5],'c'],
  ['minimum-2','a','ab',[10,5],'bc'],['minimum-2','ab','ab',[5],'c'],
  ['minimum-1','pool','ab',[],''],['minimum-0','b','abc',null,'ac']
 ]){
  const r=await outage(examples.get(id),down==='pool'?'/Common/tier91_pool':members(down).join(','));
  const n=Number(id.at(-1));
  group(r.priority_before,n,n?[10]:null,members(before));
  group(r.priority_after,n,groups,members(after));
  assert.deepEqual(r.trace.priority,r.priority_before);
  assert.equal(r.eligible_before,3);
  assert.equal(r.eligible_after,down==='pool'?0:3-down.length);
  for(const [i,m] of r.members.entries()){
   assert.equal(m.priority_group,[10,10,5][i]);
   assert.equal(m.priority_active_before,members(before).includes(m.member));
   assert.equal(m.priority_active_after,members(after).includes(m.member));
  }
  assert.equal(r.status,after?'REVIEW':'FAIL');
 }
});

test('incomplete, ambiguous and unsupported settings cannot manufacture active groups',async()=>{
 const source=examples.get('minimum-1');
 const many=Array.from({length:129},(_,i)=>'/Common/member'+i+':8080 { address 192.0.2.'+(i+1)+' }').join(' ');
 for(const text of [
  source.replace('min-active-members 1','min-up-members 1'),
  source.replace('min-active-members 1','min-active-members 4294967296'),
  source.replace('priority-group 10','priority-group 10 priority-group 5'),
  source.replace('priority-group 10','priority-group -1'),
  source.replace('priority-group 10','priority-group 10 state down'),
  source.replace('priority-group 10','priority-group 10 session monitor-disabled'),
  source.replace('members { ','members { '+many+' ')
 ]){
  const r=await inspect({mode:3,base:text,flow:JSON.stringify(request)});
  const trace=r.flow.before;
  assert.equal(trace.priority.status,'UNKNOWN');
  assert.ok(trace.priority.reason);
  for(const key of ['active_groups','active_count','active_members','threshold_met'])assert.equal(trace.priority[key],null);
  assert.ok(trace.members.every(m=>m.priority_active===null));
 }
});
