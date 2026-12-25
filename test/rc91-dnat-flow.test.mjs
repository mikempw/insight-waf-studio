// Independently specify the expected endpoint matrix. The request trace
// cannot observe any actual server connection, health or selected member.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';

const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.report=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
const lookup=new Map(dnatVectors().map(r=>[r.id,r.commands]));
const vip='198.51.100.101';
const servers=['192.0.2.81','192.0.2.82'];

for(const [family,port] of [['http',80],['https',443]]){
 const flow=JSON.stringify({source:'192.0.2.17',destination:vip,port,protocol:'tcp'});
 async function trace(label,mode){
  const commands=lookup.get(family+'-'+label);
  const stage=mode==='stage',supply=mode==='undo';
  const base=stage?labBase:serviceBaseline(commands);
  const change=(stage?commands:commands.slice(4,supply?5:undefined)).join('\n');
  const target='17.5.1.6'+(supply?'\n'+commands[5]+'\n':'');
  ctx.report=null;
  await ctx.onmessage({data:{base,change,mode:supply?8:7,target,strict:true,flow,network:''}});
  assert.ok(ctx.report?.flow&&!ctx.report.native_verified&&!ctx.report.applied,label);
  return ctx.report;
 }
 function endpoint(t,address,service){
  const d=t.dnat;
  assert.ok(d);
  assert.equal(d.status,'CONFIGURED');
  assert.equal(d.traffic_verified,false);
  assert.equal(d.native_verified,false);
  assert.equal(d.address_mode,address?'ENABLED':'DISABLED');
  assert.equal(d.port_mode,service?'ENABLED':'DISABLED');
  const expected=servers.map((ip,i)=>({member:'/Common/qa_backend_'+(i?'b':'a')+':8080',
   configured_address:ip,configured_port:8080,address:address?ip:vip,port:service?8080:port}));
  assert.deepEqual(d.members,expected);
  assert.deepEqual(t.members.map(m=>[m.address,m.port]),expected.map(m=>[m.address,m.port]));
 }

 test(family+' predicts destination and port independently on staged and existing listeners',async()=>{
  for(const [key,a,p] of [['address',false,true],['port',true,false],['both',false,false],['enable',true,true]]){
   const prior=key!=='enable';
   const staged=await trace(key+'-forward','stage');
   const edited=await trace(key+'-forward','edit');
   assert.equal(staged.flow.before.outcome,'NO_MATCH');
   assert.deepEqual(staged.flow.after,edited.flow.after);
   endpoint(edited.flow.before,prior,prior);
   endpoint(edited.flow.after,a,p);
   assert.equal(edited.status,'PASS');
   assert.equal(edited.rollback_gate.verified,true);
   assert.deepEqual(edited.flow.rollback.trace,edited.flow.before);
   const good=await trace(key+'-reverse','undo');
   const wrong=await trace(key+'-wrong','undo');
   assert.equal(good.rollback_gate.verified,true);
   assert.equal(good.flow.rollback.matches_modeled_path,true);
   assert.deepEqual(good.flow.rollback.trace,edited.flow.before);
   assert.equal(wrong.status,'FAIL');
   assert.equal(wrong.rollback_gate.verified,false);
   assert.ok(wrong.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
   assert.deepEqual(wrong.flow.after,good.flow.after);
  }
 });

 test(family+' never treats an explicit default as restoration of an omitted field',async()=>{
  for(const [label,mode] of [['implicit-forward','edit'],['implicit-reverse','undo'],['partial-forward','edit']]){
   const result=await trace(label,mode);
   assert.notEqual(result.status,'PASS');
   assert.equal(result.rollback_gate.verified,false);
   endpoint(result.flow.after,false,false);
  }
 });
}
