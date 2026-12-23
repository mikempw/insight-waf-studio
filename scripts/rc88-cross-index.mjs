// Distill an attended, validation-only receipt without storing commands or host information.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {inputs,inputDigest,workerBytes} from '../test/rc88-cross-trial.mjs';
import {expectedPredictions} from '../test/rc88-prediction-trial.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const modules=['asm,ltm','apm,ltm'];
const target=new URL('../public/rc88-paired-data.mjs',import.meta.url);
export async function compilePair(receipt){
 const {started,finished,evidence,profiles,predictions,reports}=receipt;
 const engine=hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
 const src=workerBytes(),worker=hash(src),proposals=inputs();
 assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&finished>started&&finished-started<=1800000);
 assert.match(evidence,/^[0-9a-f]{64}$/);
 assert.deepEqual(receipt,{result:'OBSERVED',status:'HOLD',purpose:'ve-cross',version:'17.5.1.6',build:'0.0.25',
  started,finished,evidence,profiles,reports,worker,engine,inputs:inputDigest(),predictions,
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 assert.equal(new Set(proposals.map(r=>r.sha256)).size,100);
 for(const arr of [reports,predictions,profiles])assert.equal(arr.length,2);
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.output=r};
 runInNewContext(src,context);
 const rows=[],conflicts=[],unsafe=[],summary=[];
 const refs=expectedPredictions(),reviews=await reviewOptions();
 assert.equal(new Set(reviews.map(r=>r.hash)).size,67);
 for(const review of reviews)assert.ok(proposals.some(p=>p.sha256===review.hash));
 for(const [i,m] of modules.entries()){
  assert.ok(['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(profiles[i].reason));
  assert.deepEqual(profiles[i],{modules:m,reason:profiles[i].reason});
  const base=modeledBaseline(m),baselineSha256=hash(base);
  assert.equal(reports[i].length,100);
  assert.equal(predictions[i].length,100);
  const counts={modules:m,accepted:0,rejected:0,unknown:0,originals:0,originalsAccepted:0};
  for(const [j,{text:change,sha256:proposalSha256}] of proposals.entries()){
   assert.equal(hash(change),proposalSha256);
   const response=reports[i][j], [exit,native,...codes]=response;
   const rejected=['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(native);
   assert.ok(native==='ACCEPTED'||rejected||native==='MONITOR_WARNING'||native==='INCONCLUSIVE');
   if(native!=='INCONCLUSIVE')assert.equal(exit,rejected?1:0);
   assert.ok(Number.isInteger(exit)&&exit>=0&&exit<=255);
   assert.equal(codes.length,native==='MCPD_REJECTED'?1:0);
   if(codes.length)assert.match(codes[0],/^[0-9a-f]{8}$/);
   const expected=refs[i].rows.find(r=>r.sha256===proposalSha256);
   if(expected)assert.deepEqual(response,[expected.exit,expected.status,...expected.codes]);
   context.output=null;
   await context.onmessage({data:{mode:1,base,change,network:'',strict:true,target:'17.5.1.6'}});
   const tx=context.output,strict=tx.status,warnings=[...new Set(Array.from(tx.findings,r=>r.code))];
   assert.equal(tx.strict,true);
   assert.equal(tx.native_verified,false);
   assert.equal(tx.change_report.sha256.proposal,proposalSha256);
   assert.equal(tx.change_report.sha256.baseline,baselineSha256);
   assert.equal(predictions[i][j],strict);
   assert.equal(tx.rollback_gate.verified,strict==='PASS');
   const template=change.includes('@EPHEMERAL@');
   const query={version:receipt.version,build:receipt.build,modules:m,proposalSha256,baselineSha256};
   const prior=lookupMcpd(query);
   if(prior&&(prior.native!==native||prior.codes.join()!==codes.join()))conflicts.push([i,j]);
   if(strict==='PASS'&&native!=='ACCEPTED')unsafe.push([i,j]);
   counts[native==='ACCEPTED'?'accepted':rejected?'rejected':'unknown']++;
   if(reviews.some(r=>r.hash===proposalSha256)){
    counts.originals++;
    if(native==='ACCEPTED')counts.originalsAccepted++;
   }
   rows.push([m,proposalSha256,baselineSha256,template,native,codes,strict,warnings]);
  }
  summary.push(counts);
 }
 return {version:receipt.version,build:receipt.build,worker,finished,evidence,summary,conflicts,unsafe,rows};
}
export function renderPair(pair){
 return '// Generated from test/rc88-cross-live.json. Lab observations, never a deployment grant.\nexport default '+
  JSON.stringify(pair)+';\n';
}
if(import.meta.main){
 const receipt=JSON.parse(readFileSync('test/rc88-cross-live.json'));
 const pair=await compilePair(receipt);
 const {rows,...report}=pair;
 console.log(JSON.stringify(report));
 const output=renderPair(pair);
 if(process.argv[2]==='--write')writeFileSync(target,output);
 else assert.equal(readFileSync(target,'utf8').replaceAll('\r\n','\n'),output);
}
