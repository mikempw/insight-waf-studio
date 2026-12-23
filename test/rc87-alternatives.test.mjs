import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {cases86} from './rc86-cases.mjs';
import live from './rc86-live.json' with {type:'json'};
import {verifiedAlternative,warningExamples} from '../public/verified-alternatives.mjs';

const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
const base='sys global-settings { hostname lab.example.invalid }\n';
async function verify(change,undo){
 context.result=null;
 await context.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',
   target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 return context.result;
}

test('all 47 practice warnings have exact alternatives with freshly verified offline recovery',async()=>{
 const records=cases86(),targets=new Set(),sources=new Set();
 for(const [key,count] of [['ltm/Pool monitor',2],['ltm/Create pool',9],
    ['ltm/Create virtual server',18],['asm/Policy attachment',18]]){
   const examples=warningExamples(key);
   assert.equal(examples.length,count);
   assert.equal(new Set(examples.map(x=>x.label)).size,count);
   for(const {index,text} of examples){
     assert.equal(text,records[index].text);
     const r=await verify(text);
     const before=JSON.stringify(r);
     const alt=await verifiedAlternative(text,r,verify);
     assert.equal(JSON.stringify(r),before);
     assert.equal(alt.source,index);
     assert.equal(alt.candidate,records[alt.destination].text);
     assert.equal(text.replace(alt.before,alt.after),alt.candidate);
     for(const i of [alt.source,alt.destination]){
       assert.equal(live.review.rows[i].sha256,records[i].sha256);
       assert.equal(live.review.rows[i].status,'ACCEPTED');
     }
     assert.equal(r.status,'REVIEW');
     assert.equal(r.rollback_gate.verified,false);
     const explicit=await verify(alt.candidate,alt.undo);
     assert.equal(explicit.manual_rollback.matches_baseline,true);
     assert.equal(explicit.rollback_gate.verified,true);
     assert.equal(explicit.native_verified,false);
     targets.add(alt.destination);
     sources.add(alt.source);
   }
 }
 assert.equal(sources.size,47);
 assert.equal(targets.size,22);
 assert.equal([...targets].some(i=>sources.has(i)),false);
 assert.deepEqual(warningExamples('apm/Access profile'),[]);
});

test('changed input, unmatched context and incomplete recovery cannot inherit a control',async()=>{
 const [{text}]=warningExamples('asm/Policy attachment');
 const r=await verify(text);
 const unexpected=()=>assert.fail('Unexpected alternative check');
 for(const input of [text+' ',text.replace('qa_waf','shop'),text.replace('inactive','active')]){
   assert.equal(await verifiedAlternative(input,r,unexpected),null);
 }
 for(const edit of [x=>x.strict=false,x=>x.native_verified=true,x=>x.target_version='17.5.1.5',
    x=>x.status='PASS',x=>x.findings=[],x=>x.findings.push({code:'OTHER'}),x=>x.rollback_gate.verified=true,
    x=>x.change_report.sha256.baseline='0'.repeat(64)]){
   const changed=structuredClone(r);
   edit(changed);
   assert.equal(await verifiedAlternative(text,changed,unexpected),null);
 }
 for(const edit of [x=>x.status='REVIEW',x=>x.change_report.decision='BLOCK',
    x=>delete x.change_report.decision,x=>x.findings.push({code:'UNSUPPORTED'}),
    x=>x.generated_rollback.matches_baseline=false,x=>x.generated_rollback.script+=' ',
    x=>x.change_report.sha256.proposal='1'.repeat(64),x=>x.rollback_gate.verified=false]){
   assert.equal(await verifiedAlternative(text,r,async input=>{
     const changed=await verify(input);
     edit(changed);
     return changed;
   }),null);
 }
});
