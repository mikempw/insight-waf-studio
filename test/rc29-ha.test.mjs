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

import {checkMirror} from './rc29-ha-mirror.mjs';

test('attended mirror readiness requires a matching live flow after rejoin',()=>{
 const active={
   failover:'Failover active for 0d 00:00:59',
   sync:'Status   In Sync',
   mirror:`traffic-group-1  [0.0]  connected closed 0 0 2 0 0 0 0
traffic-group-1  [0.1]  connected closed 1 0 2 0 0 2 0`,
   connections:`Sys::Connections
198.18.77.4:54706 198.18.77.3:8080 198.18.78.3:54706 198.18.78.5:8443 tcp 0 (tmm: 1) none none
Total records returned: 1`
 };
 const standby={...active,failover:'Failover standby',mirror:active.mirror.replaceAll('0 2 0 0','0 0 0 0')};
 assert.deepEqual(checkMirror(active,standby),{sample:'MATCHING_MIRROR',deploymentEnabled:false});
 for(const change of [
   {failover:'Failover active'}, {failover:'Failover forced_offline'}, {sync:'Status   Changes Pending'},
   {mirror:''}, {mirror:active.mirror.replace('connected','closed')},
   {mirror:active.mirror.replace('[0.1]','[0.2]')}, {mirror:active.mirror.replace(/2 0$/,'2 2')},
   {connections:'Sys::Connections\nTotal records returned: 0'},
   {connections:active.connections.replace('78.5','78.4')}
 ])assert.throws(()=>checkMirror(active,{...standby,...change}));
});
