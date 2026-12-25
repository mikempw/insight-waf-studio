// Local replay guards for the editor. No device, network, or filesystem writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dual,dualUndo} from './rc29-network.mjs';
import {boundHttp,httpDraft} from '../public/rc91-http-builder.mjs';
import {httpVectors} from '../public/rc91-http-vectors.mjs';
import index from '../public/rc91-http-data.mjs';

const worker={TextEncoder,TextDecoder,atob,postMessage:value=>worker.result=structuredClone(value)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function replay({baseline,proposal,undo}){
 worker.result=null;
 await worker.onmessage({data:{mode:8,strict:true,base:baseline,change:proposal,network:'',target:'17.5.1.6\n'+undo}});
 assert.ok(worker.result&&!worker.result.error);
 return worker.result;
}
const complete=httpDraft('combined');
const check=(tx,{baseline,proposal,undo}=complete)=>boundHttp(tx,baseline,proposal,undo);

test('the complete synthetic rollback and each omission bind only to their own paired transcript',async()=>{
 let total=0;
 for(const {id,commands} of httpVectors()){
  const draft=httpDraft(id);
  const full=id==='combined';
  if(!full&&!id.startsWith('omit-')){
   assert.equal(draft,null);
   continue;
  }
  assert.ok(Object.isFrozen(draft));
  assert.equal(draft.proposal,dual.join('\n'));
  assert.equal(draft.proposal+'\n'+draft.undo,commands.join('\n'));
  assert.equal(draft.undo,dualUndo.filter(line=>line!==draft.omitted).join('\n'));
  const tx=await replay(draft),proof=await check(tx,draft);
  assert.equal(tx.rollback_gate.verified,full);
  assert.equal(proof.verified,full);
  assert.equal(proof.id,id);
  assert.equal(proof.record.first[0],'forward');
  assert.equal(proof.record.second[0],id);
  assert.equal(proof.record.prefixes.length,7);
  assert.equal(!!proof.record.history,full);
  if(!full){
   assert.equal((await check(tx)).record,null);
   assert.ok(tx.manual_rollback.residual_objects.length);
  }
  total++;
 }
 assert.equal(total,9);
});

test('unrelated baselines, edited inputs, stale proof, and automatic rollback never inherit a paired record',async()=>{
 const tx=await replay(complete);
 const none={id:null,verified:false,record:null};
 for(const key of ['baseline','proposal','undo'])
  assert.deepEqual(await check(tx,{...complete,[key]:complete[key]+'\n'}),none,key);
 for(const mutate of [
  x=>x.strict=false,x=>x.applied=true,x=>x.native_verified=true,x=>x.cancelled=true,
  x=>x.target_version='17.5.1.5',x=>x.rollback_gate.source='generated',x=>x.forward_status='FAIL',
  x=>x.change_report.rollback.gate.source='generated',
  ...['baseline','proposal','rollback'].map(k=>x=>x.change_report.sha256[k]='0'.repeat(64))
 ]){
  const changed=structuredClone(tx);
  mutate(changed);
  assert.deepEqual(await check(changed),none);
 }
 const edited={...complete,proposal:complete.proposal.replace('type automap','type none')};
 const valid=await replay(edited);
 assert.equal(valid.rollback_gate.verified,true);
 assert.deepEqual(await check(valid,edited),none);
});

test('a partial manual check cannot pass even with an exact paired reference',async()=>{
 const tx=await replay(complete);
 for(const mutate of [
  x=>x.rollback_gate.verified=false,x=>x.change_report.rollback.gate.required=false,
  x=>x.manual_rollback.matches_baseline=false,x=>x.manual_rollback.residual_objects.push('net vlan /Common/qa_client'),
  x=>x.manual_rollback.steps.pop(),x=>x.manual_rollback.steps.reverse(),x=>x.manual_rollback.steps[0].status='FAIL',
  x=>x.manual_rollback.coverage.gap_count++,x=>x.change_report.coverage_gaps++
 ]){
  const changed=structuredClone(tx);
  mutate(changed);
  assert.equal((await check(changed)).verified,false);
 }
});

test('edited archive bytes invalidate both kinds of recorded evidence without changing local verification',async()=>{
 const tx=await replay(complete);
 const saved=index.history.runs[0].outage[0];
 try{
  index.history.runs[0].outage[0]++;
  const mismatch=await check(tx);
  assert.equal(mismatch.record,null);
  assert.equal(mismatch.verified,true);
 }finally{index.history.runs[0].outage[0]=saved}
 assert.ok((await check(tx)).record.history);
});
