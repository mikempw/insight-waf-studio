import {refusalCodes} from '../scripts/rc91-review-baseline.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {generate,checkStrict} from '../scripts/rc91-matrix-index.mjs';
import {readObservation,parts,profiles} from '../scripts/rc91-matrix.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {matrixLookup as fullLookup,fullLookup as historicalLookup} from '../public/rc88-full-lookup.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');

test('publish only a reviewed matrix after comparing current offline outcomes to both VE receipts',async()=>{
 assert.equal(await generate(),readFileSync('public/rc91-matrix-data.mjs','utf8').replaceAll('\r\n','\n'));
});

test('verify every recorded result, changed diagnostics, warning and baseline binding',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 const active=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(hash(active),matrix.activeStrictWorker);
 assert.equal(hash(workerBytes()),matrix.worker);
 runInNewContext(active,ctx);
 const unique=new Set();
 let checked=0,tightened=0,verified=0,udpTlsReview=0,archivedUpdates=0;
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
    const recorded=r.predictions[p][i];
    const update=matrix.activeStrict[sha256+'-'+p];
    if(Number.isInteger(part)){
     const historical=historicalLookup(q);
     assert.equal(historical.strict,recorded);
     if(update){
      archivedUpdates++;
      assert.deepEqual([ref.strict,ref.warnings],update);
      assert.notDeepEqual([historical.strict,historical.warnings],update);
      if(ref.strict==='PASS'){
       assert.deepEqual([native,codes,recorded,ref.warnings],['ACCEPTED',[],'REVIEW',[]]);
       const capacity=part===4&&((i>=48&&i<=55)||(i>=119&&i<=127)||(i>=134&&i<=142));
       const asm=modules==='asm,ltm'&&(part===1&&i>=125&&i<=143&&i%5!==4||part===3&&[142,181].includes(i));
       assert.ok(asm||capacity||part===2&&[164,165].includes(i)||part===3&&i===27||
         part===5&&p===1&&[123,125,126,149,151].includes(i));
      }else{
      assert.equal(ref.strict,'FAIL');
      const scoped=refusalCodes[part]?.[i];
      if(scoped){
       assert.equal(scoped[0],sha256);
       assert.ok(scoped[2].every(reason=>update[1].includes(reason)));
       assert.ok(native.endsWith('_REJECTED'));
      }else if(update[1].includes('AFM_LIST_FORMAT')){
       assert.equal(native,'SYNTAX_REJECTED');
       assert.deepEqual(codes,[]);
      }else assert.equal(native,update[1].some(code=>['MEMBER_CONNECTION_LIMIT','NODE_CONNECTION_LIMIT'].includes(code))?'INPUT_REJECTED':'MCPD_REJECTED');
      }
     }else assert.deepEqual(ref,historical);
    }else assert.equal(update,undefined);
    assert.equal(ref.exact,!ref.template&&!native.endsWith('_WARNING'));
    for(const patch of [{version:'17.5.1.5'},{build:'0.0.24'},{modules:profiles[1-p]},
     {baselineSha256:hash(base+' ')},{proposalSha256:hash(change+' ')}]){
     assert.equal(fullLookup({...q,...patch}),null);
    }
    if(update||!Number.isInteger(part)||ref.latestCheck?.correctionIndex!=null){
     ctx.tx=null;
     await ctx.onmessage({data:{mode:1,target:r.version,base,change,strict:true,network:''}});
     assert.equal(ref.strict,ctx.tx.status);
     assert.deepEqual(ref.warnings,[...new Set(Array.from(ctx.tx.findings,f=>f.code))]);
     checkStrict(part,i,recorded,r.reports[p][i],ctx.tx);
     if(ref.strict!==recorded&&ref.strict==='PASS'){
      assert.equal(ref.rollback,true);
      assert.equal(native,'ACCEPTED');
      if(p===1&&((part===5&&i===151)||(part==='pairs'&&[1,39,40,41,42,43,44,47].includes(i)))){
       assert.equal(ctx.tx.change_report.decision,'BLOCK');
       const [hazard]=ctx.tx.change_report.factors;
       assert.deepEqual([hazard.code,hazard.points],['URL_FILTER_UNTESTED',80]);
      }
      if(p===1&&((part===5&&i===149)||(part==='pairs'&&[16,124,131,137,142,146,149].includes(i)))){
       assert.equal(ctx.tx.change_report.decision,'BLOCK');
       const [hazard]=ctx.tx.change_report.factors;
       assert.deepEqual([hazard.code,hazard.points],['URL_CATEGORY_UNTESTED',80]);
      }
      if(p===1&&(['stacks','transport'].includes(part)&&[4,36].includes(i)||part==='constraints'&&i===8)){
       assert.equal(ctx.tx.change_report.decision,'BLOCK');
       const [hazard]=ctx.tx.change_report.factors;
       assert.deepEqual([hazard.code,hazard.points],['ACCESS_PROFILE_REVIEW',80]);
      }
      verified++;
     }else if(ref.strict!==recorded){
      tightened++;
      assert.equal(ref.rollback,false);
      if(ref.strict==='REVIEW')udpTlsReview++;
     }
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
 assert.equal(checked,4202);
 assert.equal(unique.size,2101);
 assert.equal(tightened,1030);
 // The UDP and Client SSL record already predicted PASS before strict review.
 assert.equal(verified,179);
 assert.equal(archivedUpdates,453);
 assert.equal(udpTlsReview,0);
});

test('publication refuses any unreviewed strict change or release of rollback',()=>{
 const reject={status:'FAIL',rollback_gate:{verified:false},change_report:{decision:'BLOCK'},
  findings:[{level:'FAIL',code:'UDP_TCP_PROFILE'},{level:'FAIL',code:'ROLLBACK_REQUIRED'}]};
 const observed=[1,'MCPD_REJECTED','01070734'];
 const accept=[0,'ACCEPTED'];
 const review={...reject,status:'REVIEW',findings:[{level:'REVIEW',code:'UDP_CLIENTSSL_REVIEW'},
  {level:'REVIEW',code:'ROLLBACK_REQUIRED'}]};
 const profileFailure={...reject,findings:[{level:'FAIL',code:'FASTL4_CONFLICT'},reject.findings[1]]};
 checkStrict(2,184,'REVIEW',observed,profileFailure);
 assert.throws(()=>checkStrict(2,183,'REVIEW',observed,profileFailure));
 assert.throws(()=>checkStrict(2,184,'PASS',observed,profileFailure));
 assert.throws(()=>checkStrict('transport',86,'REVIEW',observed,profileFailure));
 assert.throws(()=>checkStrict('variants',48,'REVIEW',accept,profileFailure));
 checkStrict('constraints',7,'PASS',observed,reject);
 checkStrict('transport',1,'REVIEW',observed,reject);
 assert.throws(()=>checkStrict('transport',91,'PASS',accept,review));
 // A matching historical status alone must never validate the listener.
 const unbound={...review,status:'PASS',rollback_gate:{verified:true}};
 assert.throws(()=>checkStrict('transport',91,'PASS',accept,unbound));
 const limit={...reject,findings:[{level:'FAIL',code:'MEMBER_CONNECTION_LIMIT'},reject.findings[1]]};
 checkStrict(3,4,'REVIEW',[1,'INPUT_REJECTED'],limit);
 for(const args of [
  [3,5,'REVIEW',[1,'INPUT_REJECTED'],limit],
  [4,20,'REVIEW',[1,'INPUT_REJECTED'],limit],
  [3,4,'PASS',[1,'INPUT_REJECTED'],limit],
  [3,4,'REVIEW',[1,'INPUT_REJECTED'],reject],
  [3,4,'REVIEW',[1,'INPUT_REJECTED','00000000'],limit],
  ['constraints',7,'PASS',accept,reject],
  ['constraints',1,'PASS',observed,reject],
  ['transport',2,'PASS',observed,reject],
  ['transport',65,'PASS',observed,reject],
  ['transport',1,'PASS',observed,{...reject,rollback_gate:{verified:true}}],
  ['transport',1,'PASS',observed,{...reject,findings:reject.findings.slice(0,1)}],
  ['transport',1,'PASS',observed,{...reject,change_report:{decision:'REVIEW'}}],
  ['transport',91,'FAIL',accept,review],
  ['transport',91,'PASS',observed,review],
  ['transport',90,'PASS',accept,review],
  ['pairs',1,'REVIEW',observed,reject]
 ])assert.throws(()=>checkStrict(...args));
});
