import {limits} from './rc91-limit-history.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {report} from '../scripts/rc88-full-report.mjs';
import {selectCases} from './ve-corpus.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {fullLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import stored from './rc88-full-report.json' with {type:'json'};

const digest=x=>createHash('sha256').update(x).digest('hex');
const live=await report();
test('all seven paired receipts reproduce the full catalog results and rejection codes',()=>{
 assert.deepEqual(live.report,stored);
 assert.equal(stored.receipts.length,7);
 assert.deepEqual(stored.different,[]);
 for(const [m,p] of Object.entries(stored.profiles)){
  assert.equal(p.cases,1353);
  assert.equal(p.templates,2);
  assert.deepEqual([p.unsafe,p.unknown,p.falseFailures,p.drift],[[],[],[],[]]);
  assert.deepEqual(p.tally.ACCEPTED,m==='asm,ltm'?[770,0,264]:[787,0,247]);
  assert.deepEqual(p.tally.MCPD_REJECTED,[0,85,161]);
  assert.deepEqual(p.tally.INPUT_REJECTED,[0,18,8]);
  assert.deepEqual(p.tally.SYNTAX_REJECTED,[0,28,13]);
  assert.deepEqual(p.tally.MONITOR_WARNING,[0,0,2]);
  assert.deepEqual(p.tally.APM_LOG_WARNING,[0,0,4]);
  assert.deepEqual(p.codeChanges,m==='asm,ltm'?[520,928].map(index=>({index,earlierCodes:['01020036'],codes:['01020056']})):[]);
 }
});

test('replay every live declaration in the browser and verify the matching appliance result, limits and holds',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 const archived={TextEncoder,TextDecoder,atob,postMessage:r=>archived.result=r};
 runInNewContext(workerBytes(),archived);
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const parts=stored.receipts.map(({part})=>selectCases('rc88-full-asm-'+part));
 let checks=0,blockedRejections=0;
 for(const {index,modules,sha256,template,strict,native,codes,earlierCodes} of live.rows){
  const base=modeledBaseline(modules),change=parts[Math.floor(index/194)][index%194].text;
  const q={modules,proposalSha256:sha256,baselineSha256:digest(base),version:stored.version,build:stored.build};
  const ref=fullLookup(q);
  assert.equal(ref.template,template);
  assert.equal(ref.native,native);
  assert.deepEqual(ref.codes,codes);
  assert.deepEqual(ref.earlierCodes,earlierCodes);
  assert.equal(ref.strict,strict);
  assert.ok(Date.parse(ref.recheckedAt)>Date.parse(ref.recordedAt));
  assert.deepEqual(ref.repeatCodes,index===284&&modules==='apm,ltm'?['01020036']:codes);
  for(const patch of [{modules:'ltm'},{version:'17.5.1.5'},{build:'0.0.23'},
   {proposalSha256:digest(change+' ')},{baselineSha256:digest(base+' ')}])
   assert.equal(fullLookup({...q,...patch}),null);
  ctx.result=null;
  const data={mode:1,strict:true,target:stored.version,base,change,network:''};
  await archived.onmessage({data});
  assert.equal(archived.result.status,strict);
  await ctx.onmessage({data});
  const limit=limits.find(x=>x.index===index);
  if(limit){
   assert.deepEqual([sha256,native,strict,codes],[limit.digest,'INPUT_REJECTED','REVIEW',[]]);
   assert.deepEqual(Array.from(ctx.result.findings,f=>f.code),[limit.failure,...limit.reviews,'ROLLBACK_REQUIRED']);
  }
  const expected=limit||[524,566].includes(index)?'FAIL':strict;
  assert.equal(ctx.result.status,expected);
  const result=await recordedMerge(base,change,modules,stored.version,ctx.result);
  if(index===284&&modules==='apm,ltm'){
   assert.match(result.message,/01020056.*repeat returned 01020036.*case 282/);
   assert.equal(result.blocked,true);
  }
  assert.equal(result.eligible,false);
  assert.equal(result.match,ref.exact);
  assert.equal(result.comparison.strict,expected);
  assert.equal(result.comparison.deploymentEnabled,false);
  if(template||native!=='ACCEPTED'||strict!=='PASS')assert.equal(result.blocked,true);
  if(native.endsWith('_REJECTED'))blockedRejections++;
  if(earlierCodes.length)assert.match(result.message,/01020056.*01020036/);
  checks++;
 }
 assert.equal(checks,2706);
 assert.equal(blockedRejections,626);
});
