import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {acceptedReview,compareRecordedProfiles} from '../public/rc88-accepted-review.mjs';
import archive from '../public/rc88-mcpd-index.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const profile=(modules,change)=>({modules,base:modeledBaseline(modules),change,version:'17.5.1.6',build:'0.0.25'});
const worker={TextEncoder,TextDecoder,atob,postMessage:tx=>worker.tx=tx};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function inspect(data){
 worker.tx=null;
 await worker.onmessage({data});
 return structuredClone(worker.tx);
}
function checkHeld(record){
 assert.ok(record.blocked&&Object.isFrozen(record));
 for(const key of ['eligible','nativeVerified','rollbackVerified','deploymentEnabled'])assert.equal(record[key],false);
 for(const key of ['base','change','undo','script'])assert.equal(Object.hasOwn(record,key),false);
}
test('each profile comparison retains the original hold and replays the other inventory independently',async()=>{
 await prepareFull();
 const seen=new Set(),compared=new Set();
 let heldProfiles=0,peers=0,prior=0,blocks=0,omitted=0;
 for(const {part} of start.results){
  const receipt=readReceipt(part);
  for(const [i,{sha256,text}] of selectCases('rc88-full-asm-'+part).entries()){
   if(seen.has(sha256))continue;
   seen.add(sha256);
   if(!receipt.reports.every(rows=>rows[i][1]==='ACCEPTED'))continue;
   assert.equal(hash(text),sha256);
   for(const modules of start.profiles){
    const input=profile(modules,text);
    const lookup=m=>matrixLookup({...input,modules:m,baselineSha256:hash(modeledBaseline(m)),proposalSha256:sha256});
    const first=lookup(modules);
    if(!first?.exact||first.strict!=='REVIEW')continue;
    const expected=new Set(start.profiles.filter(m=>m!==modules&&lookup(m)?.strict==='PASS'));
    for(const [v,b,m,p,base,template,result,strict,rollback] of archive.rows){
     if(v===input.version&&b===input.build&&p===sha256&&!template&&result==='ACCEPTED'&&strict==='PASS'&&
        rollback&&!start.profiles.includes(m)&&base===hash(modeledBaseline(m)))expected.add(m);
    }
    const calls=[];
    const result=await compareRecordedProfiles(input,async data=>{
     const tx=await inspect(data);
     assert.equal(data.change,text);
     calls.push([data.base,tx.status,tx.rollback_gate.verified]);
     return tx;
    });
    if(!expected.size){
     assert.equal(result,null);
     assert.equal(calls.length,0);
     continue;
    }
    assert.ok(result,[part,i,modules].join('/'));
    // The editor offers the comparison only after testing the held original.
    const original=await acceptedReview({...input,keepSettingProfile:true},inspect);
    assert.ok(original?.blocked&&original?.structuralMatch,[part,i,modules].join('/'));
    checkHeld(result);
    assert.equal(result.proposalSha256,sha256);
    assert.equal(result.baselineSha256,hash(input.base));
    assert.deepEqual(calls.shift(),[input.base,'REVIEW',false]);
    assert.deepEqual(result.comparisons.map(r=>r.modules),[...expected]);
    compared.add(sha256);
    heldProfiles++;
    for(const detail of result.comparisons){
     checkHeld(detail);
     assert.ok(detail.accepted&&detail.modeledRestoration&&detail.negativeControlRejected);
     const base=modeledBaseline(detail.modules);
     assert.notEqual(base,input.base);
     assert.equal(detail.baselineSha256,hash(base));
     assert.deepEqual(calls.splice(0,3),[[base,'PASS',true],[base,'PASS',true],[base,'FAIL',false]]);
     if(detail.modules==='apm,ltm'&&/^apm url-filter /m.test(text)){
      assert.equal(detail.decision,'BLOCK');
      assert.match(detail.risk,/^URL_FILTER_UNTESTED/);
      assert.equal(detail.risk.includes('URL_CATEGORY_UNTESTED'),text.includes('sys url-db url-category '));
      assert.equal(detail.risk.includes('NO_BACKEND'),text.includes('ltm pool /Common/rc91_pool { }'));
     }
     if(detail.decision==='BLOCK'){
      assert.ok(detail.risk&&detail.reason);
      blocks++;
     }
     if(detail.omitted.length){
      assert.deepEqual(detail.omitted,['sslo']);
      omitted++;
     }
     if(start.profiles.includes(detail.modules))peers++;
     else prior++;
    }
    assert.equal(calls.length,0);
   }
  }
 }
 assert.deepEqual([seen.size,compared.size,heldProfiles,peers,prior,blocks,omitted],[8880,519,707,331,385,237,6]);
});

test('reject stale inputs, substituted reports and attempts to reuse a successful inverse as a control',async()=>{
 await prepareFull();
 const text=selectCases('rc88-full-asm-guards')[1].text;
 const input=profile('apm,ltm',text);
 const calls=[];
 const report=await compareRecordedProfiles(input,async data=>{
  const tx=await inspect(data);
  calls.push(tx);
  return tx;
 });
 assert.ok(report.comparisons[0].risk);
 for(const patch of [{version:'17.5.1.7'},{build:'0.0.26'},{modules:'asm,ltm'},{base:input.base+'\n'},
  {change:text+' '},{change:text.replaceAll('waf91_','edited_')},{change:selectCases('rc88-full-asm-accessprobe')[0].text}]){
  assert.equal(await compareRecordedProfiles({...input,...patch},inspect),null);
 }
 for(const edit of [
  c=>{c[0].change_report.sha256.baseline=c[1].change_report.sha256.baseline;},
  c=>{c[1].generated_rollback.script+=' ';},
  c=>{c[1].change_report.decision='REVIEW';},
  c=>{c[2].manual_rollback.matches_baseline=false;},
  c=>{c[2].native_verified=true;},
  c=>{c[3]=c[2];},
  c=>{c[3].change_report.sha256.rollback=c[2].change_report.sha256.rollback;},
  c=>{c[3].manual_rollback.residual_objects=['wrong'];}
 ]){
  const copy=structuredClone(calls);
  edit(copy);
  assert.equal(await compareRecordedProfiles(input,async()=>copy.shift()),null);
 }
 const changed={...input};
 assert.equal(await compareRecordedProfiles(changed,async data=>{changed.base+=' ';return inspect(data)}),null);
});

test('filter comparison requires every service block during generation, restoration and the negative control',async()=>{
 await prepareFull();
 const input=profile('asm,ltm',selectCases('rc88-full-asm-cover1')[56].text);
 const calls=[];
 const result=await compareRecordedProfiles(input,async request=>{
  const tx=await inspect(request);
  calls.push(tx);
  return tx;
 });
 assert.equal(result.comparisons[0].risk,'URL_FILTER_UNTESTED + URL_CATEGORY_UNTESTED + NO_BACKEND');
 assert.equal(calls.length,4);
 for(const index of [1,2,3]){
  for(const code of ['URL_FILTER_UNTESTED','URL_CATEGORY_UNTESTED','NO_BACKEND']){
   const copy=structuredClone(calls);
   const r=copy[index].change_report;
   r.factors=r.factors.filter(f=>f.code!==code);
   assert.equal(await compareRecordedProfiles(input,async()=>copy.shift()),null);
  }
 }
});
