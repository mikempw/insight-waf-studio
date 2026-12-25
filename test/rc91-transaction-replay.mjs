import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
export const hash=s=>createHash('sha256').update(s).digest('hex');
export const read=name=>readFileSync(name,'utf8').replaceAll('\r\n','\n');
const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(read('public/offline-worker.js'),ctx);
export async function inspect(base,change,rollback){
 ctx.tx=null;
 const target='17.5.1.6';
 await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,
  target:rollback?target+'\n'+rollback:target}});
 const tx=ctx.tx;
 assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
 assert.equal(tx.change_report.sha256.proposal,hash(change));
 assert.equal(tx.change_report.sha256.baseline,hash(base));
 if(rollback)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
 if(process.env.STUDIO_GATEWAY_CLI==='1'||process.env.STUDIO_LIMITS_CLI==='1'||process.env.STUDIO_SNI_CLI==='1'){
  const r=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:10000,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,rollback,target,strict:true})});
  assert.equal(r.status,{PASS:0,REVIEW:2,FAIL:1}[tx.status]);
  assert.deepEqual(JSON.parse(r.stdout),tx);
 }
 return tx;
}
