import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {fixture,pins} from './rc30-live-ltm.mjs';
import {dualUndo} from './rc29-network.mjs';
import {httpDraft,httpFlowRequest,boundHttp} from '../public/rc91-http-builder.mjs';
import {affinityLookup} from '../public/rc91-affinity-builder.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import index from '../public/rc91-affinity-data.mjs';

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

test('only the two reconstructed affinity modes qualify as additional HTTP examples',async()=>{
 let total=0;
 for(const {id} of affinityVectors()){
  const row=httpDraft(id);
  if(!['source','fast'].includes(id)){
   assert.equal(row,null,id);
   continue;
  }
  assert.ok(Object.isFrozen(row));
  assert.equal(row.proposal,fixture(id).join('\n'));
  assert.equal(row.undo,dualUndo.join('\n'));
  assert.deepEqual(httpFlowRequest(id).down,[]);
  const tx=await replay(row),check=await bind(tx,row);
  assert.equal(check.id,id);
  assert.equal(check.verified,true);
  const {record}=check;
  assert.equal(record.history.fixtureSha256,pins[id]);
  assert.equal(record.first[0],id);
  assert.equal(record.second[0],id+'-combined');
  assert.deepEqual(record.history,index.history[id]);
  assert.equal(record.prefixes,undefined);
  total+=record.history.sample.requests+(record.history.initial?.requests??0);
  assert.deepEqual(record.repairs.map(r=>r.id),Object.keys(index.repairs));
  for(const {id,reason,before,after} of record.repairs){
   assert.equal(index.repairs[id].alternative,after.id);
   assert.equal(reason,index.repairs[id].reason);
   assert.ok(before.pair.every(([kind,code])=>kind==='R'&&code));
   assert.ok(after.pair.every(([kind])=>kind==='A'));
   assert.deepEqual(before.commands.slice(0,7),after.commands.slice(0,7));
  }
 }
 assert.equal(total,96);
 assert.deepEqual(httpFlowRequest('combined').down,['/Common/qa_backend_a:8443']);
});

test('edits, other modes, partial undo, and stale inventory never transfer a reference',async()=>{
 const row=httpDraft('source'),tx=await replay(row);
 const none={id:null,verified:false,record:null};
 for(const draft of [httpDraft('combined'),httpDraft('fast'),{...row,undo:dualUndo.slice(1).join('\n')},
  {...row,proposal:row.proposal+' '},{...row,baseline:row.baseline+' '}])
  assert.deepEqual(await bind(tx,draft),none);
 assert.equal(await affinityLookup(httpDraft('fast'),tx.change_report.sha256),null);
 assert.equal(await affinityLookup({...row},tx.change_report.sha256),null);
 const stale=structuredClone(tx);
 stale.change_report.sha256.rollback='0'.repeat(64);
 assert.deepEqual(await bind(stale,row),none);
});

test('modified affinity counters or comparison advice lose their pinned reference',async()=>{
 const row=httpDraft('fast'),tx=await replay(row);
 const field=index.repairs[Object.keys(index.repairs)[0]];
 for(const [object,key] of [[index.history.fast.sample,'requests'],[field,'reason'],[index,'historicalBuildVerified']]){
  const prior=object[key];
  try{
   object[key]='changed';
   const mismatch=await bind(tx,row);
   assert.equal(mismatch.verified,true);
   assert.equal(mismatch.record,null);
  }finally{object[key]=prior}
 }
 assert.ok((await bind(tx,row)).record.history);
});
