// Synthetic request traces only. A matching path cannot demonstrate full
// configuration restoration, load distribution, live health or TMM traffic.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {labBase} from '../public/rc91-tmsh.mjs';
import {editBaseline} from '../public/rc91-edit-baseline.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';

const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const sha=s=>createHash('sha256').update(s).digest('hex');
const commands=new Map(editVectors().map(r=>[r.id,r.commands]));
const a='/Common/qa_backend_a:8080',b='/Common/qa_backend_b:8080',extra='/Common/qa_backend_b:8081';
const request={source:'192.0.2.17',destination:'198.51.100.101',port:80,protocol:'tcp'};
async function inspect(lines,{base=editBaseline,undo='',protocol='tcp'}={}){
 const change=lines.join('\n'),target='17.5.1.6'+(undo?'\n'+undo:'');
 const flow=JSON.stringify({...request,protocol});
 ctx.tx=null;
 await ctx.onmessage({data:{mode:undo?8:7,base,change,target,strict:true,network:'',flow}});
 const tx=ctx.tx;
 assert.ok(tx?.flow&&!tx.error,tx?.error??change);
 assert.deepEqual([tx.mode,tx.strict,tx.native_verified,tx.applied],['transaction',true,false,false]);
 assert.equal(tx.change_report.sha256.baseline,sha(base));
 assert.equal(tx.change_report.sha256.proposal,sha(change));
 if(undo)assert.equal(tx.change_report.sha256.rollback,sha(undo));
 assert.equal(tx.flow.request.protocol,protocol);
 return tx;
}
const edit=id=>inspect(commands.get(id).slice(4));
function supplied(name,kind='reverse',protocol='tcp'){
 const forward=commands.get(name+'-forward');
 const undo=commands.get(name+'-'+kind).slice(forward.length).join('\n')+'\n';
 return inspect(forward.slice(4),{undo,protocol});
}
function active(trace,members,groups){
 assert.equal(trace.priority.native_verified,false);
 assert.deepEqual(trace.priority.active_members,members);
 assert.deepEqual(trace.priority.active_groups,groups);
 assert.equal(trace.priority.active_count,members.length);
 for(const m of trace.members){
  assert.equal(m.priority_active,members.includes(m.member));
  if(m.admin_disabled)assert.equal(m.priority_active,false);
 }
}

test('all 44 staged traces agree with the populated service and its 43 edits',async()=>{
 assert.equal(commands.size,44);
 const service=await inspect(commands.get('service-forward'),{base:labBase});
 assert.equal(service.flow.before.outcome,'NO_MATCH');
 const start=service.flow.after;
 assert.equal(start.virtual,'/Common/qa_vip');
 assert.equal(start.pool,'/Common/qa_origin');
 assert.equal(start.load_balancing,'ratio-member');
 assert.deepEqual(start.members.map(m=>[m.member,m.address,m.port,m.priority_group]),
  [[a,'192.0.2.81',8080,10],[b,'192.0.2.82',8080,5]]);
 active(start,[a],[10]);
 for(const [id,lines] of commands){
  if(id==='service-forward')continue;
  const staged=await inspect(lines,{base:labBase});
  const populated=await edit(id);
  assert.deepEqual(populated.flow.before,start,id);
  assert.deepEqual(staged.flow.after,populated.flow.after,id);
  if(id.endsWith('-cleanup'))assert.equal(populated.flow.after.outcome,'NO_MATCH');
  if(id.endsWith('-reverse'))assert.deepEqual(populated.flow.after,start,id);
 }
});

test('all eleven correct explicit reversals restore the modeled service and all wrong reversals fail the configuration gate',async()=>{
 const names=[...commands.keys()].filter(id=>id.endsWith('-reverse')).map(id=>id.split('-')[0]);
 assert.equal(names.length,11);
 for(const name of names){
  const correct=await supplied(name),wrong=await supplied(name,'wrong');
  assert.equal(correct.rollback_gate.source,'supplied');
  assert.equal(correct.rollback_gate.verified,true,name);
  assert.equal(correct.flow.rollback.matches_modeled_path,true,name);
  assert.deepEqual(correct.flow.rollback.trace,correct.flow.before,name);
  assert.deepEqual(wrong.flow.after,correct.flow.after,name);
  assert.equal(wrong.status,'FAIL',name);
  assert.equal(wrong.rollback_gate.verified,false,name);
  assert.ok(wrong.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),name);
  if(name==='monitor'){
   assert.equal(wrong.flow.status,'CHANGED');
   assert.deepEqual(wrong.flow.changed_fields,['health']);
   assert.equal(wrong.flow.rollback.matches_modeled_path,false);
   assert.deepEqual(wrong.flow.before.health.monitors,['/Common/http']);
   assert.deepEqual(wrong.flow.after.health.monitors,['/Common/tcp']);
   assert.deepEqual(wrong.flow.rollback.trace.health.monitors,['/Common/https']);
  }else if(name==='limit'){
   assert.ok(wrong.changes.some(c=>c.fields.includes('connection-limit')));
   assert.equal(wrong.flow.status,'CHANGED');
   assert.equal(wrong.flow.review,true);
   assert.deepEqual(wrong.flow.changed_fields,['limits']);
   assert.equal(wrong.flow.rollback.matches_modeled_path,false);
   for(const [trace,cap] of [[wrong.flow.before,100],[wrong.flow.after,200],[wrong.flow.rollback.trace,150]]){
    assert.equal(trace.limits.status,'CONFIGURED');
    assert.equal(trace.limits.traffic_verified,false);
    assert.deepEqual(trace.limits.member_limits,[{member:a,connection_limit:null,node_connection_limit:cap}]);
   }
  }else if(name==='ratio'){
   // Distribution is outside the request trace. The configuration diff
   // and rollback gate must still catch the unintended residual ratio.
   assert.ok(wrong.changes.some(c=>c.fields.includes('members')));
   assert.equal(wrong.flow.status,'UNCHANGED');
   assert.equal(wrong.flow.rollback.matches_modeled_path,true);
  }else if(['protocol','profile','snat','switch'].includes(name)){
   assert.equal(wrong.flow.rollback,undefined,name);
  }else assert.equal(wrong.flow.rollback.matches_modeled_path,false,name);
 }
});

test('priority changes candidate groups while administrative disablement can leave no candidates',async()=>{
 const {flow}=await supplied('priority','wrong');
 assert.deepEqual(flow.changed_fields,['priority','members']);
 active(flow.before,[a],[10]);
 active(flow.after,[b],[15]);
 active(flow.rollback.trace,[a,b],[10]);
 // These two synthetic session controls are additional offline probes.
 for(const disabled of [[a],[a,b]]){
  const list=disabled.map(m=>m+' { session user-disabled }').join(' ');
  const tx=await inspect(['modify ltm pool /Common/qa_origin members modify { '+list+' }']);
  const t=tx.flow.after,none=disabled.length===2;
  assert.deepEqual(t.members.filter(m=>m.admin_disabled).map(m=>m.member),disabled);
  active(t,none?[]:[b],none?[]:[5]);
  assert.equal(t.outcome,none?'NO_CANDIDATES':'POOL');
  assert.equal(t.priority.threshold_met,!none);
  if(none)assert.ok(tx.flow.review&&!tx.rollback_gate.verified);
 }
});

test('member endpoints, service pool and translation change independently',async()=>{
 for(const [name,ids] of Object.entries({add:[a,b,extra],remove:[a],replace:[a,extra],switch:[b]})){
  const {flow}=await supplied(name);
  const t=flow.after;
  assert.equal(t.member_count,ids.length);
  assert.deepEqual(t.members.map(m=>m.member),ids);
  for(const member of t.members){
   assert.equal(member.address,member.member===a?'192.0.2.81':'192.0.2.82');
   assert.equal(member.port,member.member===extra?8081:8080);
  }
  const switched=name==='switch';
  assert.equal(flow.pool_changed,switched);
  assert.equal(t.pool,switched?'/Common/qa_alternate':'/Common/qa_origin');
  assert.equal(t.priority.status,switched?'DISABLED':'MODELED');
  active(t,switched?[b]:[a],switched?null:[10]);
  assert.deepEqual(t.snat,{type:'automap'});
 }
 const {flow}=await supplied('snat');
 assert.deepEqual(flow.changed_fields,['snat']);
 assert.deepEqual(flow.before.snat,{type:'automap'});
 assert.deepEqual(flow.after.snat,{type:'none'});
});

test('TCP profile removal differs from a switch to UDP and invalid controls cannot verify rollback',async()=>{
 const {flow}=await supplied('profile');
 assert.deepEqual(flow.changed_fields,['profiles']);
 assert.deepEqual(flow.before.profiles,['/Common/tcp','/Common/http']);
 assert.deepEqual(flow.after.profiles,['/Common/tcp']);
 const tcp=await supplied('protocol'),udp=await supplied('protocol','reverse','udp');
 assert.deepEqual([tcp.flow.before.outcome,tcp.flow.after.outcome],['POOL','NO_MATCH']);
 assert.ok(tcp.flow.review);
 assert.deepEqual([udp.flow.before.outcome,udp.flow.after.outcome],['NO_MATCH','POOL']);
 assert.deepEqual(udp.flow.after.profiles,['/Common/udp']);
 assert.deepEqual(udp.flow.rollback.trace,udp.flow.before);
 for(const id of ['protocol-only','profile-only','priority-missing-member','add-duplicate','ratio-zero','switch-missing']){
  const tx=await edit(id);
  assert.equal(tx.flow.status,'NOT_RUN',id);
  assert.equal(tx.flow.after,null,id);
  assert.equal(tx.rollback_gate.verified,false,id);
 }
 for(const id of ['monitor-missing','snat-missing']){
  const tx=await edit(id);
  assert.notEqual(tx.status,'PASS');
  assert.equal(tx.rollback_gate.verified,false);
  if(id==='snat-missing'&&tx.flow.after){
   assert.equal(tx.flow.status,'INDETERMINATE');
   assert.match(tx.flow.after.warnings.join(' '),/Cannot resolve the SNAT pool/);
  }
 }
});
