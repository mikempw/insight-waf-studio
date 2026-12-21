import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const job=JSON.parse(readFileSync('offline/examples/jobs/ha.json','utf8'));
const peer=job.peer.replace('/Common/tcp','/Common/http');
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function review(right){
 const data={mode:11,base:JSON.stringify({...job,peer:right}),network:'',change:'',target:''};
 await ctx.onmessage({data});
 assert.equal(ctx.result.native_verified,false);
 return ctx.result;
}

test('synthetic HA pair compares ConfigSync identities without exposing addresses',async()=>{
 for(const addr of ['192.0.2.22','192.0.2.20%2']){
   const r=await review(peer.replace('192.0.2.20',addr));
   assert.notEqual(r.status,'PASS');
   assert.equal(r.sync_model,'DIFFERENCES');
   assert.equal(r.difference_count,1);
   assert.ok(r.findings.some(f=>f.code==='SYNC_ADDRESS_DRIFT'));
   assert.ok(!JSON.stringify(r).includes(addr));
 }
 for(const right of [peer,peer.replace('192.0.2.20','192.0.2.20%0')]){
   const r=await review(right);
   assert.equal(r.status,'PASS',JSON.stringify(r.findings));
   assert.equal(r.sync_model,'MATCHING_SELECTION');
 }
});

test('HA diagnostics cannot authorize trust, sync or traffic-group writes',async()=>{
 for(const change of [
   'create cm device-group /Common/qa_pair type sync-failover',
   'modify cm device /Common/a configsync-ip 192.0.2.24',
   'modify cm trust-domain /Common/Root ca-devices add { /Common/b }',
   'run cm config-sync to-group /Common/pair',
   'run sys failover standby traffic-group /Common/front'
 ]){
   const data={mode:7,strict:true,base:job.base,network:'',change,target:'17.5.1.6'};
   await ctx.onmessage({data});
   const r=ctx.result;
   assert.notEqual(r.status,'PASS',change);
   assert.notEqual(r.rollback_gate?.verified,true,change);
   assert.notEqual(r.native_verified,true,change);
 }
});
