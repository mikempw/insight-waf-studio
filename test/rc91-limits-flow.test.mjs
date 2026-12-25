// The VE receipts cover declaration validation or discarded transactions.
// All request traces and whole-pool outages in this file are hypothetical.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {limitsCases} from './rc91-limits-cases.mjs';
import {ceilingsCases} from './rc91-ceilings-cases.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {backlogVectors} from '../public/rc91-backlog-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {transitionVectors} from './rc91-transition-vectors.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sha=text=>createHash('sha256').update(text).digest('hex');
const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.result=structuredClone(tx)};
runInNewContext(read('../public/offline-worker.js'),ctx);
const request={source:'192.0.2.8',destination:'198.51.100.95',port:80,protocol:'tcp'};
async function trace(base,change,flow,mode=1,undo=''){
 ctx.result=null;
 await ctx.onmessage({data:{mode,base,change,network:'',target:'17.5.1.6'+(undo?'\n'+undo:''),
  strict:true,flow:JSON.stringify(flow)}});
 const tx=ctx.result;
 assert.ok(tx?.flow&&!tx.error&&!tx.applied,tx?.error);
 assert.equal(tx.native_verified,false);
 assert.equal(tx.strict,true);
 assert.equal(tx.change_report.sha256.baseline,sha(base));
 assert.equal(tx.change_report.sha256.proposal,sha(change));
 if(undo)assert.equal(tx.change_report.sha256.rollback,sha(undo));
 return tx.flow;
}

function configured(t){
 const policy=t.limits;
 assert.equal(policy.status,'CONFIGURED');
 assert.equal(policy.native_verified,false);
 assert.equal(policy.traffic_verified,false);
 assert.ok(policy.reason.length>0);
 for(const key of ['queued','queue_occupancy','active_connections','selected_member','retries_remaining']){
  assert.equal(policy[key],undefined);
  assert.equal(t[key],undefined);
 }
 return policy;
}
function value(line,key){
 const tokens=line.split(' '), i=tokens.indexOf(key);
 if(i<0)return null;
 const raw=tokens[i+1];
 if(/^\d+$/.test(raw))return Number(raw);
 if(raw==='enabled'||raw==='disabled')return raw==='enabled';
 return raw;
}
function expected(text,prefix,policy){
 const lines=text.trimEnd().split('\n');
 const pool=lines.find(s=>s.startsWith('ltm pool '));
 const vip=lines.find(s=>s.startsWith('ltm virtual '));
 for(const key of ['queue-on-connection-limit','queue-depth-limit','queue-time-limit',
     'reselect-tries','slow-ramp-time','service-down-action']){
  assert.equal(policy[key.replaceAll('-','_')],value(pool,key),key);
 }
 assert.equal(policy.service_down_immediate_action,value(vip,'service-down-immediate-action'));
 assert.equal(policy.virtual_connection_limit,value(vip,'connection-limit'));
 const rows=[];
 for(const suffix of 'abc'){
  const node=prefix+suffix,member=node+':8080';
  const options=pool.split(member+' { ')[1]?.split(' }')[0];
  if(!options)continue;
  const connection_limit=value(options,'connection-limit');
  const node_connection_limit=value(lines.find(s=>s.startsWith('ltm node '+node+' ')),'connection-limit');
  if(connection_limit!==null||node_connection_limit!==null)rows.push({member,connection_limit,node_connection_limit});
 }
 assert.deepEqual(policy.member_limits,rows);
}

for(const [part,cases,prefix,digest] of [
 ['limits',limitsCases(),'/Common/health91_','86e761f61f59c9853d47465e28d00c23611a71a4da83420cc606bd325a7f9a09'],
 ['ceilings',ceilingsCases(),'/Common/ceiling91_','2b9d62f677d9b5d0901e562791adca02fd1358cadce1de621b0ff7548256f264'],
]){
 test(part+' keeps the configured values separate from a whole-pool outage on both profiles',async()=>{
  const raw=read('rc91-ve-matrix-'+part+'.json'),receipt=JSON.parse(raw);
  assert.equal(sha(raw),digest);
  assert.equal(receipt.inputs,sha(JSON.stringify(cases.map(c=>c.sha256))));
  assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
   [true,true,false,false]);
  for(const [i,{modules}] of receipt.profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {text,index,module:id} of cases){
    const outcome=receipt.reports[i][index][1];
    const down=[prefix+'pool'];
    const f=await trace(base,text,{...request,down});
    assert.equal(f.before.limits,undefined,id);
    assert.equal(f.review,true,id);
    if(outcome!=='ACCEPTED'){
     assert.ok(['SYNTAX_REJECTED','MCPD_REJECTED','INPUT_REJECTED'].includes(outcome),id);
     assert.equal(f.status,'NOT_RUN',id);
     assert.equal(f.after,null,id);
     continue;
    }
    const normal=await trace(base,text,request);
    assert.equal(normal.review,true,id);
    assert.ok(normal.changed_fields.includes('limits'),id);
    assert.equal(normal.after.pool,prefix+'pool',id);
    const policy=configured(normal.after);
    expected(text,prefix,policy);
    assert.deepEqual(configured(f.after),policy,id);
    assert.deepEqual(normal.after.members,f.after.members,id);
    const scenario=f.after.resilience;
    assert.equal(scenario.native_verified,false,id);
    assert.equal(scenario.traffic_verified,false,id);
    assert.equal(scenario.status,'NO_CANDIDATES',id);
    assert.equal(scenario.eligible_before,normal.after.member_count,id);
    assert.equal(scenario.eligible_after,0,id);
    assert.deepEqual(scenario.priority_after.active_members,[],id);
    assert.equal(scenario.queued,undefined,id);
   }
  }
 });
}

test('36 populated edits compare only connection settings and expose incomplete modeled undo',async()=>{
 const rows=backlogVectors();
 assert.equal(rows.length,37);
 const initial=serviceBaseline(rows[0].commands);
 const client={...request,destination:'198.51.100.101'};
 for(const {id,commands} of rows.slice(1)){
  assert.equal(serviceBaseline(commands),initial);
  const [change,undo]=commands.slice(4);
  const f=await trace(initial,change,client,undo?8:7,undo);
  const before=configured(f.before);
  assert.equal(before.queue_on_connection_limit,false);
  assert.equal(before.queue_depth_limit,20);
  assert.equal(before.queue_time_limit,300);
  assert.equal(f.review,true,id);
  if(/^(invalid|negative|excess)-/.test(id)){
   assert.equal(f.status,'NOT_RUN',id);
   assert.equal(f.after,null,id);
   continue;
  }
  assert.equal(f.status,'CHANGED',id);
  assert.deepEqual(f.changed_fields,['limits'],id);
  const after=configured(f.after);
  assert.deepEqual(after.member_limits,before.member_limits,id);
  assert.deepEqual(f.after.priority,f.before.priority,id);
  assert.deepEqual(f.after.members,f.before.members,id);
  const restored=configured(f.rollback.trace);
  const partial=id.endsWith('-partial');
  assert.equal(f.rollback.matches_modeled_path,!partial,id);
  if(partial)assert.notDeepEqual(restored,before,id);
  else assert.deepEqual(restored,before,id);
 }
});

test('a final-state trace cannot certify intermediate queue activation or use a last-hop pool for member limits',async()=>{
 const client={...request,destination:'198.51.100.101'};
 const rows=transitionVectors(),byName=new Map();
 assert.equal(rows.length,26);
 for(const {id,commands} of rows){
  const staged=await trace(labBase,commands.join('\n'),client,7);
  if(commands.length>4){
   const populated=await trace(serviceBaseline(commands),commands.slice(4).join('\n'),client,7);
   assert.deepEqual(populated.after,staged.after,id);
  }
  byName.set(id,staged.after);
 }
 const memberA='/Common/qa_backend_a:8080',memberB='/Common/qa_backend_b:8080';
 for(const prefix of ['', 'bare-']){
  const at=key=>byName.get(prefix+key);
  const setup=at('setup');
  assert.equal(configured(setup).queue_on_connection_limit,false);
  assert.equal(configured(at('depth')).queue_depth_limit,40);
  // Equality at the end is not a statement about safety at every prefix.
  for(const id of ['restore','disable','hidden'])assert.deepEqual(at(id),setup,id);
  assert.deepEqual(at('cap-first'),at('cap-last'));
  const limits=configured(at('cap-first'));
  assert.equal(limits.queue_on_connection_limit,true);
  assert.deepEqual(limits.member_limits,[
   {member:memberA,connection_limit:20,node_connection_limit:prefix?null:100},
   {member:memberB,connection_limit:20,node_connection_limit:null}
  ]);
  assert.deepEqual(at('disable-first'),at('disable-last'));
  const disabled=configured(at('disable-first'));
  assert.equal(disabled.queue_on_connection_limit,false);
  assert.deepEqual(disabled.member_limits.map(m=>m.connection_limit),[0,0]);
 }
 // The original setup contains a node cap, even after both member limits
 // are cleared. The bare fixture deliberately removes that prerequisite.
 for(const name of ['uncapped','clear']){
  const policy=configured(byName.get(name));
  assert.equal(policy.queue_on_connection_limit,true);
  assert.equal(policy.member_limits[0].node_connection_limit,100);
  assert.equal(byName.get('bare-'+name),null);
 }
 assert.equal(byName.get('last-hop').outcome,'NO_POOL');
 assert.equal(byName.get('last-hop').limits,undefined);
 assert.equal(byName.get('pool-first'),null);
 for(const key of ['listener-first','listener-last']){
  assert.equal(byName.get(key).outcome,'NO_MATCH');
  assert.equal(byName.get(key).limits,undefined);
 }
});
