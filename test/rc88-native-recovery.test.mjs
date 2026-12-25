// Full-report parity for the 73 original recovery exercises. Inputs are
// repository fixtures. No operator credentials or device exports.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {runInNewContext} from 'node:vm';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recoveryReview} from '../public/rc88-recovery-review.mjs';

test('native CLI reproduces every WASM rehearsal, including damaged inverses and conditional settings',
 {skip:process.platform!=='linux'||process.arch!=='x64',timeout:120000},async t=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const bytes=readFileSync('offline/bin/linux-x86_64/bigip-offline');
 assert.equal(createHash('sha256').update(bytes).digest('hex'),'1f4cc95f9aebbd3ddeede5ddd949632ae795035a195f7bc18513d5ba160f67a8');
 const cwd=mkdtempSync(join(tmpdir(),'rc88-undo-'));
 try{
  const bin=join(cwd,'verifier');
  writeFileSync(bin,bytes,{mode:0o500});
  const entries=await reviewOptions();
  assert.equal(entries.length,73);
  let checks=0,broken=0,manual=0;
  const inspect=async data=>{
   ctx.result=null;
   await ctx.onmessage({data});
   const tx=structuredClone(ctx.result);
   assert.ok(data.strict&&[1,9].includes(data.mode)&&data.network==='');
   const [version,...rest]=data.target.split('\n');
   assert.equal(version,'17.5.1.6');
   const args=['merge','base','change','--strict','--target',version];
   writeFileSync(join(cwd,'base'),data.base,{mode:0o600});
   writeFileSync(join(cwd,'change'),data.change,{mode:0o600});
   if(data.mode===9){
    assert.ok(rest.length);
    writeFileSync(join(cwd,'undo'),rest.join('\n'),{mode:0o600});
    args.push('--rollback','undo');
    manual++;
   }
   const child=spawnSync(bin,args,{cwd,env:{},timeout:10000,maxBuffer:4194304,encoding:'utf8'});
   assert.equal(child.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.ok(isDeepStrictEqual(JSON.parse(child.stdout),tx),'CLI and browser reports differ');
   checks++;
   if(tx.manual_rollback?.status==='FAIL')broken++;
   return tx;
  };
  for(const e of entries){
   const r=await recoveryReview(e.source,inspect);
   const expected=e.template?'CREDENTIAL_REQUIRED':e.setting?(e.setting.prior?'BASELINE_REQUIRED':'RESIDUAL_STATE'):'ALTERNATIVE';
   assert.equal(r.status,expected,e.source);
   assert.ok(r.blocked&&!r.eligible&&!r.deploymentEnabled&&!r.rollbackVerified);
   if(e.setting?.prior){
    const alt=await recoveryReview(e.source,inspect,{base:e.row.platformExample.base+e.setting.prior});
    assert.equal(alt.status,e.setting.kind==='sslo'?'OMIT':'EXCERPT_RESTORED',e.source);
    assert.ok(alt.blocked&&!alt.eligible&&!alt.deploymentEnabled);
   }
  }
  t.diagnostic(JSON.stringify({checks,manual,broken}));
  assert.equal(broken,402);
 }finally{rmSync(cwd,{recursive:true,force:true})}
});
