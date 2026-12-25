// Read-only editor bindings. The RC.32 samples do not prove rollback or
// the outcome of a future request with the same network configuration.
import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {priority,priority6,identity,identity6} from './rc32-live.mjs';
import {dualUndo} from './rc29-network.mjs';
import {httpDraft,httpFlowRequest,boundHttp} from '../public/rc91-http-builder.mjs';
import {dualLookup,dualTitle} from '../public/rc91-dual-builder.mjs';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import index from '../public/rc91-dual-data.mjs';
import prior from './rc32-traffic.json' with {type:'json'};

const worker={TextEncoder,TextDecoder,atob,postMessage:value=>worker.result=structuredClone(value)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function replay(draft){
 worker.result=null;
 await worker.onmessage({data:{mode:8,base:draft.baseline,change:draft.proposal,network:'',
  target:'17.5.1.6\n'+draft.undo,strict:true}});
 assert.ok(worker.result&&!worker.result.error);
 return worker.result;
}
const bind=(tx,draft)=>boundHttp(tx,draft.baseline,draft.proposal,draft.undo);

test('the HTTP editor pairs only the two original priority command sets and keeps all four historical runs distinct',async()=>{
 const names=new Set();
 for(const {id} of dualVectors()){
  const draft=httpDraft(id);
  if(!['four','six'].includes(id)){
   assert.equal(draft,null,id);
   continue;
  }
  const v6=id==='six';
  names.add(id);
  assert.ok(Object.isFrozen(draft));
  assert.equal(draft.proposal,(v6?priority6:priority).join('\n'));
  assert.equal(draft.undo,dualUndo.join('\n'));
  assert.deepEqual(httpFlowRequest(id),{source:v6?'2001:db8:77::4':'198.18.77.4',
   destination:v6?'2001:db8:77::3':'198.18.77.3',port:80,protocol:'tcp',vlan:'/Common/qa_client',
   down:['/Common/qa_backend_a:8443']});
  const tx=await replay(draft),proof=await bind(tx,draft);
  assert.equal(proof.id,id);
  assert.equal(proof.verified,true);
  assert.equal(tx.native_verified,false);
  assert.equal(tx.applied,false);
  const {first,second,history,repairs}=proof.record;
  assert.equal(first[0],id);
  assert.equal(second[0],id+'-combined');
  assert.equal(history.fixtureSha256,v6?identity6:identity);
  assert.deepEqual(history.sample,v6?prior.ipv6:prior.ipv4);
  assert.deepEqual(history.initial,v6?prior.ipv6Initial:undefined);
  assert.deepEqual(history.timing,v6?prior.ipv6Timing:undefined);
  assert.deepEqual(repairs.map(row=>row.id),Object.keys(index.repairs));
  assert.equal(new Set(repairs.map(row=>dualTitle(row.id))).size,repairs.length);
  for(const row of repairs){
   assert.equal(index.repairs[row.id].alternative,row.after.id);
   assert.ok(row.before.pair.every(([kind,code])=>kind==='R'&&code));
   assert.ok(row.after.pair.every(([kind])=>kind==='A'));
   assert.notDeepEqual(row.before.commands,row.after.commands);
   assert.deepEqual(row.before.commands.slice(0,4),row.after.commands.slice(0,4));
  }
 }
 assert.deepEqual([...names].sort(),['four','six']);
});

test('an edited listener, rollback, address family or starting configuration cannot inherit the replay',async()=>{
 const draft=httpDraft('six'),tx=await replay(draft);
 for(const wrong of [httpDraft('four'),httpDraft('combined'),httpDraft('source'),
  {...draft,proposal:draft.proposal.replace('priority-group 10','priority-group 15')},
  {...draft,undo:dualUndo.slice(0,7).join('\n')},{...draft,baseline:draft.baseline+' '}])
  assert.deepEqual(await bind(tx,wrong),{id:null,verified:false,record:null});
 assert.equal(await dualLookup(httpDraft('four'),tx.change_report.sha256),null);
 assert.equal(await dualLookup({...draft},tx.change_report.sha256),null);
});

test('edited timing or reply counters invalidate the archive, leaving the offline gate independent',async()=>{
 const draft=httpDraft('six'),tx=await replay(draft),{sample,initial,timing}=index.history.six;
 for(const [row,key] of [[initial,'failedAtSeconds'],[timing.samples,2],[sample.probes[2],'seconds'],
  [sample.probes[1],'current'],[sample.probes[3],'traffic'],[index,'historicalBuildVerified']]){
  const before=row[key];
  try{
   row[key]='changed';
   const proof=await bind(tx,draft);
   assert.equal(proof.verified,true);
   assert.equal(proof.record,null);
  }finally{row[key]=before}
 }
 assert.ok((await bind(tx,draft)).record.history);
});
