// The RC.29 HTTP receipt binds the command arrays only. The running baseline
// and client tuple were not retained. Use a synthetic empty lab and one valid
// source on the client subnet. All worker calls are local, including controls.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dual,dualUndo} from './rc29-network.mjs';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';

const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
const sha=text=>createHash('sha256').update(text).digest('hex');
const source='test/rc29-traffic.json';
const raw=read(source);
const audit=trafficCoverage(path=>path===source?raw:read(path)); // checks LF receipt and fixture pins
const receipt=JSON.parse(raw);
const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
const request={source:'198.18.77.4',destination:'198.18.77.3',port:80,protocol:'tcp',vlan:'/Common/qa_client'};
const worker={TextEncoder,TextDecoder,atob,postMessage:value=>worker.result=structuredClone(value)};
runInNewContext(read('public/offline-worker.js'),worker);

async function replay({commands=dual,inverse=dualUndo,flow={}}={}){
 const change=commands.join('\n'),undo=inverse.join('\n');
 worker.result=null;
 await worker.onmessage({data:{base,change,strict:true,mode:8,network:'',
  target:receipt.version+'\n'+undo,flow:JSON.stringify({...request,...flow})}});
 const r=worker.result;
 assert.ok(r&&!r.error,r?.error);
 assert.equal(r.strict,true);
 assert.equal(r.native_verified,false);
 assert.equal(r.applied,false);
 const {proposal,rollback}=r.change_report.sha256;
 assert.equal(proposal,sha(change));
 assert.equal(rollback,sha(undo));
 return r;
}

// Order of columns retained in RC29.md and rc29-traffic.json. Compare sets
// of eligible origins, never scheduling ratios, convergence or live health.
const origins=['/Common/qa_backend_a:8443','/Common/qa_backend_b:8443'];
const eligible=r=>r.flow.after.members.filter(m=>!m.admin_disabled).map(m=>m.member).sort();
const observed=sample=>origins.filter((_,i)=>sample[i]>0);

test('RC.29 command-bound HTTP observations agree with the strict worker candidate set',async()=>{
 assert.equal(receipt.version,'17.5.1.6');
 assert.equal(receipt.build,'0.0.25');
 assert.equal(receipt.protocol,'HTTP');
 assert.equal(receipt.mode,'standalone-sequential');
 assert.equal(receipt.fixtureSHA256,sha(JSON.stringify([dual,dualUndo])));
 assert.deepEqual(receipt.runs.map(run=>run.provisioned),[['ltm','asm'],['ltm','apm']]);
 assert.equal(audit.binding.completeBaselineAndChangeBindings,0);
 assert.equal(audit.binding.pairedRc91ValidationLinks,1);
 const [link]=audit.binding.links;
 assert.equal(link.fixtureFile,source);
 assert.equal(link.fixtureSha256,receipt.fixtureSHA256);
 assert.deepEqual(link.transcripts.map(t=>t.sha256),[sha(dual.join('\n')),sha([...dual,...dualUndo].join('\n'))]);
 assert.equal(link.trafficVerified,false);
 assert.equal(link.rollbackVerified,false);
 const r=await replay();
 assert.equal(r.status,'PASS');
 assert.equal(r.flow.before.outcome,'NO_MATCH');
 const path=r.flow.after;
 assert.equal(path.outcome,'POOL');
 assert.equal(path.virtual,'/Common/qa_vip');
 assert.equal(path.pool,'/Common/qa_origin');
 assert.equal(path.unresolved_count,0);
 assert.deepEqual(path.profiles,['/Common/tcp','/Common/http']);
 assert.deepEqual(Object.fromEntries(path.members.map(m=>[m.member,m.address+':'+m.port])),{
  [origins[0]]:'198.18.78.4:8443',[origins[1]]:'198.18.78.5:8443'
 });
 assert.deepEqual(eligible(r),origins);
 let replies=0;
 for(const run of receipt.runs){
  // The HTTP monitor's observed outage is external evidence. The worker
  // still lists both configured members while only B replied.
  for(const phase of ['baseline','outage','recovered']){
   const sample=run[phase];
   assert.equal(sample[2],0);
   replies+=sample[0]+sample[1];
   if(phase==='outage'){
    assert.deepEqual(run.monitorDuringOutage,['offline','available']);
    assert.deepEqual(observed(sample),eligible(r).filter((_,i)=>run.monitorDuringOutage[i]==='available'));
   }else assert.deepEqual(observed(sample),eligible(r));
  }
  assert.equal(run.originalFingerprintRestored,true);
 }
 assert.equal(replies,48);
 assert.deepEqual(r.generated_rollback.script.trim().split('\n'),dualUndo);
 assert.equal(r.manual_rollback.matches_baseline,true);
 assert.equal(r.rollback_gate.source,'supplied');
 assert.equal(r.rollback_gate.verified,true);
 assert.deepEqual(r.flow.rollback.trace,r.flow.before);
});

test('synthetic listener misses do not inherit the historical HTTP path',async()=>{
 for(const flow of [{source:'198.18.76.4'},{destination:'198.18.77.4'},{port:81},
  {protocol:'udp'},{vlan:'/Common/qa_server'}]){
  const r=await replay({flow});
  assert.equal(r.status,'REVIEW',JSON.stringify(flow));
  assert.equal(r.flow.after.outcome,'NO_MATCH');
  assert.deepEqual(eligible(r),[]);
 }
});

test('a synthetic valid single-member edit loses both fixture binding and candidate agreement',async()=>{
 const commands=dual.map(line=>line.replace(' /Common/qa_backend_b:8443',''));
 assert.notEqual(sha(JSON.stringify([commands,dualUndo])),receipt.fixtureSHA256);
 const r=await replay({commands});
 assert.equal(r.status,'PASS');
 assert.deepEqual(eligible(r),[origins[0]]);
 for(const run of receipt.runs)assert.notDeepEqual(eligible(r),observed(run.baseline));
});

test('restoring the synthetic flow alone cannot excuse a residual server VLAN',async()=>{
 const inverse=dualUndo.slice(0,-1);
 assert.notEqual(sha(JSON.stringify([dual,inverse])),receipt.fixtureSHA256);
 const r=await replay({inverse});
 assert.equal(r.flow.rollback.matches_modeled_path,true);
 assert.equal(r.status,'FAIL');
 assert.deepEqual(r.manual_rollback.residual_objects,['net vlan /Common/qa_server']);
 assert.equal(r.manual_rollback.matches_baseline,false);
 assert.equal(r.rollback_gate.verified,false);
});

test('RC.30 source persistence and FastHTTP traces retain every observed origin as a candidate',async()=>{
 const {fixture,pins}=await import('./rc30-live-ltm.mjs');
 // The historical aggregate did not carry a proposal hash or individual
 // client tuples. These are reconstructions with the archived commands,
 // not evidence of a particular per-request routing decision.
 const records=JSON.parse(read('test/rc30-ltm-traffic.json'));
 assert.equal(audit.binding.completeBaselineAndChangeBindings,0);
 for(const [trial,row] of Object.entries(records)){
  const commands=fixture(row.mode);
  assert.equal(pins[row.mode],sha(JSON.stringify([commands,dualUndo])));
  assert.equal(row.proposalVerified,false);
  const sample=row.samples[0];
  const result=await replay({commands});
  assert.equal(result.status,'PASS');
  assert.equal(result.flow.after.outcome,'POOL');
  assert.equal(result.flow.after.default_persistence,row.mode==='source'?'/Common/source_addr':null);
  assert.equal(result.flow.after.fallback_persistence,null);
  assert.equal(result.flow.after.persistence_record,undefined);
  assert.deepEqual(eligible(result),origins);
  const seen=new Set();
  for(const replies of sample.sources){
   const served=observed(replies);
   if(row.mode==='source')assert.equal(served.length,1);
   else assert.equal(served.length,2);
   for(const name of served){
    assert.ok(eligible(result).includes(name));
    seen.add(name);
   }
  }
  assert.equal(seen.size,trial==='sourceInitial'?1:2);
  assert.equal(result.flow.rollback.matches_modeled_path,true);
  assert.equal(result.manual_rollback.matches_baseline,true);
 }
});

test('changing only source translation invalidates the recorded HTTP fixture even with identical eligible origins',async()=>{
 const original=await replay();
 assert.equal(receipt.fixtureSHA256,sha(JSON.stringify([dual,dualUndo])));
 assert.deepEqual(original.flow.after.snat,{type:'automap'});
 const commands=dual.map(line=>line.replace('source-address-translation { type automap }','source-address-translation { type none }'));
 assert.notEqual(receipt.fixtureSHA256,sha(JSON.stringify([commands,dualUndo])));
 const changed=await replay({commands});
 assert.deepEqual(changed.flow.after.snat,{type:'none'});
 assert.deepEqual(eligible(changed),eligible(original));
 assert.equal(changed.flow.rollback.matches_modeled_path,true);
 assert.equal(changed.native_verified,false);
});
