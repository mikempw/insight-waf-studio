import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {generate} from '../scripts/rc91-matrix-index.mjs';
import {readObservation,parts,profiles} from '../scripts/rc91-matrix.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {matrixLookup as fullLookup} from '../public/rc88-full-lookup.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');

test('publish only a reviewed matrix after comparing current offline outcomes to both VE receipts',async()=>{
 assert.equal(await generate(),readFileSync('public/rc91-matrix-data.mjs','utf8').replaceAll('\r\n','\n'));
});

test('verify every recorded result, changed diagnostics, warning and baseline binding',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(workerBytes(),ctx);
 const unique=new Set();
 let checked=0;
 for(const part of parts){
  const r=await readObservation(part);
  const inputs=selectCases('rc88-full-asm-'+part);
  for(const [i,{text:change,sha256}] of inputs.entries()){
   assert.ok(!unique.has(sha256));unique.add(sha256);
   for(const [p,modules] of profiles.entries()){
    const base=modeledBaseline(modules);
    const q={modules,version:r.version,build:r.build,proposalSha256:sha256,baselineSha256:hash(base)};
    const ref=fullLookup(q);
    const [,native,...codes]=r.reports[p][i];
    assert.equal(ref.eligible,false);
    assert.equal(ref.native,native);
    assert.deepEqual(ref.latestCheck?.codes??ref.codes,codes);
    assert.equal(Date.parse(ref.latestCheck?.at??ref.recordedAt),r.finished);
    assert.equal(ref.strict,r.predictions[p][i]);
    assert.equal(ref.exact,!ref.template&&!native.endsWith('_WARNING'));
    for(const patch of [{version:'17.5.1.5'},{build:'0.0.24'},{modules:profiles[1-p]},
     {baselineSha256:hash(base+' ')},{proposalSha256:hash(change+' ')}]){
     assert.equal(fullLookup({...q,...patch}),null);
    }
    if(!Number.isInteger(part)||ref.latestCheck?.correctionIndex!=null){
     ctx.tx=null;
     await ctx.onmessage({data:{mode:1,target:r.version,base,change,strict:true,network:''}});
     const result=await recordedMerge(base,change,modules,r.version,ctx.tx);
     assert.equal(result.match,ref.exact);
     assert.equal(result.eligible,false);
     assert.equal(result.comparison.nativeVerified,false);
     if(native!=='ACCEPTED'||ref.strict!=='PASS')assert.equal(result.blocked,true);
     if(ref.latestCheck?.correctionIndex!=null){
      assert.ok(result.message.includes('case '+ref.latestCheck.correctionIndex));
      assert.ok(result.message.includes(codes[0]));
     }
    }
    checked++;
   }
  }
 }
 assert.equal(checked,3978);
 assert.equal(unique.size,1989);
});
