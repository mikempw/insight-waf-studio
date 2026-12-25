// The accepted declaration and the corrected example have separate hashes.
// Neither grants an inverse for a missing firewall policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const ctx={atob,TextDecoder,TextEncoder,postMessage:tx=>ctx.tx=tx};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function inspect(data){
 ctx.tx=null;
 await ctx.onmessage({data});
 return structuredClone(ctx.tx);
}
const flags=['eligible','nativeVerified','rollbackVerified','deploymentEnabled'];
const request=(modules,change)=>({version:'17.5.1.6',build:'0.0.25',
 base:modeledBaseline(modules),modules,change,keepSettingProfile:true});
await prepareFull();

test('all 19 accepted missing attachments have a separate paired correction and held traffic risks',async()=>{
 let count=0;
 for(const part of ['edge','bindings']){
  const cases=selectCases('rc88-full-asm-'+part),receipt=readReceipt(part);
  assert.equal(receipt.inputs,sha(JSON.stringify(cases.map(c=>sha(c.text)))));
  const fixed=part==='edge'?[46]:[0,10,16,22,28];
  for(const [i,{text}] of cases.entries()){
   const change=text.replace(/(fw-(?:staged|enforced)-policy \/Common\/\w+?_filter)_(?:absent|missing|unknown) /g,'$1 ');
   if(change===text||receipt.reports[0][i][1]!=='ACCEPTED')continue;
   const target=cases.findIndex(c=>c.text===change);
   assert.ok(fixed.includes(target));
   for(const [side,{modules}] of receipt.profiles.entries()){
    count++;
    const pair=receipt.reports[side];
    assert.deepEqual([pair[i],pair[target]],[[0,'ACCEPTED'],[0,'ACCEPTED']]);
    const prior=request(modules,text);
    const result=await acceptedReview(prior,inspect);
    assert.equal(prior.change,text);
    assert.equal(result.kind,'STRUCTURAL_ONLY');
    assert.ok(!result.inventory&&!result.alternative);
    const {repair}=result;
    assert.equal(repair.text,change);
    assert.equal(repair.proposalSha256,sha(change));
    assert.notEqual(repair.proposalSha256,sha(text));
    assert.equal(repair.inventory.proposalSha256,sha(change));
    assert.equal(repair.inventory.omissions,16);
    assert.equal(repair.inventory.serviceCode,'AFM_ATTACHMENT_REVIEW');
    assert.equal(repair.inventory.secondaryCode,'DNS_FIREWALL_SITE');
    for(const x of [result,repair,repair.inventory]){
     assert.ok(x.blocked&&flags.every(name=>x[name]===false));
     assert.ok(!('undo' in x)&&!('script' in x));
    }
    let original=text;
    for(const {listener,from,to} of repair.changes){
     const line=original.split('\n').find(l=>l.startsWith('ltm virtual '+listener+' '));
     assert.ok(line.includes('-policy '+from+' '));
     original=original.replace(line,line.replace(from,to));
    }
    assert.equal(original,change);
    assert.equal(await acceptedReview(request(modules,text+'\n'),inspect),null);
   }
  }
 }
 assert.equal(count,38);
});

test('wrong corrected bytes, stripped hazards or missing omission evidence cannot yield a repair',async()=>{
 const input=request('asm,ltm',selectCases('rc88-full-asm-bindings')[2].text);
 for(const mutate of [
  (tx)=>{tx.change_report.sha256.proposal=sha(input.change)},
  (tx)=>{tx.change_report.factors=tx.change_report.factors.filter(f=>f.code!=='DNS_FIREWALL_SITE')},
  (tx)=>{if(tx.manual_rollback?.status==='FAIL')tx.manual_rollback.matches_baseline=true}
 ]){
  let calls=0;
  const tamper=async data=>{
   const tx=await inspect(data);
   if(data.base!==input.base&&data.change!==input.change){calls++;mutate(tx)}
   return tx;
  };
  assert.equal(await acceptedReview(input,tamper),null);
  assert.ok(calls);
 }
});
