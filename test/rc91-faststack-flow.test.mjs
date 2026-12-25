// A synthetic path trace exercises the real model. The paired receipts only
// cover transaction validation and never certify that a packet reached TMM.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {read,inspect} from './rc91-transaction-replay.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {faststackDraft} from '../public/rc91-faststack-builder.mjs';
import {orderVectors} from '../public/rc91-profile-orders.mjs';
import {faststackVectors} from '../public/rc91-faststack-vectors.mjs';
import {modeledTransport} from '../public/rc91-faststack-flow.mjs';

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(read('public/offline-worker.js'),ctx);
async function trace(mode,base,change,target,flow){
 ctx.tx=null;
 await ctx.onmessage({data:{mode,base,change,target,network:'',strict:true,flow}});
 return ctx.tx;
}
test('transaction traces distinguish the pool route, uncertain processing and absent listeners',async()=>{
 const dir=process.env.STUDIO_GATEWAY_CLI==='1'?mkdtempSync(join(tmpdir(),'studio-route-')):null;
 const counts={},orders={};
 try{
  for(const {id} of [...faststackVectors(),...orderVectors]){
   const row=faststackDraft(id);
   const tx=await inspect(labBase,row.text,row.undo);
   let request;
   const path=await modeledTransport(row,tx,async(...args)=>{
    request=args[4];
    return trace(...args);
   });
   if(tx.status==='FAIL'){
    assert.equal(path,null,id);
    assert.equal(request,undefined);
    continue;
   }
   assert.ok(path,id);
   const result=ctx.tx;
   if(dir){
    for(const [name,body] of Object.entries({base:labBase,change:row.text,undo:row.undo,request}))
     writeFileSync(join(dir,name),body,{mode:0o600});
    const cli=spawnSync(resolve('offline/bin/linux-x86_64/bigip-offline'),
     ['transaction','base','change','--strict','--target','17.5.1.6','--rollback','undo','--flow','request'],
     {cwd:dir,encoding:'utf8',timeout:10000,env:{},maxBuffer:4194304});
    assert.equal(cli.status,tx.status==='PASS'?0:2,id);
    assert.deepEqual(JSON.parse(cli.stdout),result,id);
   }
   const prefix=row.source==='fastpath'?'/Common/qa_fp_':'/Common/qa_ctl_';
   assert.deepEqual(path,{protocol:row.text.includes('ip-protocol udp')?'udp':'tcp',
    virtual:prefix+'vip',pool:prefix+'pool',backend:'192.0.2.186:443',
    uncertain:tx.status==='REVIEW',trafficVerified:false},id);
   const group=row.source==='order'?orders:counts;
   group[result.flow.status]=(group[result.flow.status]??0)+1;
   assert.equal(tx.flow,undefined);
  }
  assert.deepEqual(counts,{CHANGED:38,INDETERMINATE:21});
  assert.deepEqual(orders,{CHANGED:126});
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
});

test('changed rollback, selected listener, pool or endpoint cannot reuse a modeled trace',async()=>{
 const row=faststackDraft('bridge-fp-tcp-htwo');
 const tx=await inspect(labBase,row.text,row.undo);
 assert.ok(await modeledTransport(row,tx,trace));
 const initial=ctx.tx;
 for(const edit of [
  r=>r.change_report.sha256.rollback='a'.repeat(64),r=>r.flow.request.protocol='udp',
  r=>r.flow.request.destination='198.51.100.187',r=>r.flow.before.outcome='POOL',
  r=>r.flow.after.members[0].address='192.0.2.3',r=>r.flow.after.virtual='/Common/other',
  r=>r.flow.after.pool='/Common/other',r=>r.flow.after.health.health_verified=true,
  r=>r.flow.after.profiles.pop(),r=>r.flow.rollback.trace.virtual='/Common/extra',
  r=>r.flow.rollback.matches_modeled_path=false,r=>r.manual_rollback.matches_baseline=false,
  r=>r.native_verified=true,r=>r.applied=true,r=>r.strict=false,r=>r.flow.status='NOT_RUN'
 ]){
  const invalid=structuredClone(initial);
  edit(invalid);
  assert.equal(await modeledTransport(row,tx,async()=>invalid),null,String(edit));
 }
 for(const patch of [{text:row.text+' '},{undo:row.undo+' '},{id:'clear-fp-tcp-plain'}])
  assert.equal(await modeledTransport({...row,...patch},tx,trace),null);
});
