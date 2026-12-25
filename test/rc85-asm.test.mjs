import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import data from '../public/qualification-data.mjs';
import {webCases} from './ltm-service.mjs';
import {asmMatrix} from './rc30-asm-services.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {asmCorrections} from './rc85-asm.mjs';

function fixtures(){
 const cases=new Map(),inputs=new Map(),links=new Map();
 function add(batch,rows,row){
   const ref=batch+' #'+rows.indexOf(row);
   const item=structuredClone(data.rows.find(r=>r.sources.some(s=>s[1]===ref)));
   assert.ok(item,ref);
   const id=[item.version,item.build,item.modules,row.sha256].join('/');
   delete item.correction;
   cases.set(id,item);
   inputs.set(id,row.text);
   return id;
 }
 for(const row of asmMatrix.filter(r=>r.module.startsWith('asm/inactive/')&&!r.module.endsWith('/declaration'))){
   const active=asmMatrix.find(r=>r.module===row.module.replace('/inactive/','/active/'));
   links.set(add('rc30-asm-services',asmMatrix,row),add('rc30-asm-services',asmMatrix,active));
 }
 for(const variant of ['web/binding/inactive','web/disabled-action']){
   const row=webCases.find(r=>r.module===variant);
   links.set(add('ltm-web',webCases,row),add('ltm-web',webCases,webCases[0]));
 }
 return {cases,inputs,links};
}

test('18 ASM holds retain the original verdict and link only to replayable active controls',async()=>{
 const {cases,inputs,links}=fixtures();
 assert.equal(links.size,18);
 assert.equal(new Set(links.values()).size,17);
 const originals=structuredClone(cases);
 const modeled={'asm,ltm':0,'asm,gtm,ltm':0};
 assert.equal(asmCorrections(cases,inputs),18);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const [id,item] of cases){
   const change=inputs.get(id);
   await ctx.onmessage({data:{mode:1,strict:true,target:item.version,base:replayBase(id),network:'',change}});
   assert.equal(ctx.result.native_verified,false);
   assert.equal(ctx.result.status,'PASS');
   assert.equal(ctx.result.rollback_gate.verified,true);
   if(links.has(id)){
     assert.equal(item.verdict,'REVIEW');
     assert.equal(item.rollback,0);
     assert.ok(Object.hasOwn(modeled,item.modules));
     modeled[item.modules]++;
     assert.equal(ctx.result.generated_rollback.matches_baseline,true);
     assert.equal(ctx.result.change_report.decision,'BLOCK');
     const risk=ctx.result.change_report.factors[0];
     assert.equal(risk.code,change.includes('asm disable')?'ASM_DISABLED':'ASM_ASSOCIATION');
     assert.equal(risk.points,80);
   }
   if(!links.has(id)){
     assert.deepEqual(item,originals.get(id));
     assert.equal(ctx.result.generated_rollback.matches_baseline,true);
     continue;
   }
   const {correction,...unchanged}=item;
   assert.deepEqual(unchanged,originals.get(id));
   const target=cases.get(links.get(id));
   assert.equal(correction.reference,target.sources[0][1]);
   const disabled=change.includes('asm disable');
   const expected=disabled?change.replace('asm disable','asm enable policy /Common/qa_waf'):change.replace('{ inactive ','{ active ');
   assert.equal(inputs.get(links.get(id)),expected);
   assert.match(correction.reason,disabled?/disables web security/:/inactive/);
   assert.match(correction.reason,change.includes('blocking-mode disabled')?/remains disabled/:
      change.includes('blocking-mode enabled')?/Blocking is enabled/:/Confirm the intended blocking mode/);
 }
 assert.deepEqual(modeled,{'asm,ltm':2,'asm,gtm,ltm':16});
});

test('incomplete, stale or mismatched evidence cannot produce ASM corrections',()=>{
 for(const mutate of [
   ({cases,id})=>cases.delete(id),
   ({source})=>source.status='MCPD_REJECTED',
   ({source})=>source.rollback=1,
   ({cases,key})=>cases.delete(key),
   ({inputs,key})=>inputs.set(key,inputs.get(key)+' '),
   ({inputs,id})=>inputs.set(id,inputs.get(id)+' '),
   ({target})=>target.version='17.5.1.5',
   ({target})=>target.build='0.0.24',
   ({target})=>target.modules='asm',
   ({target})=>target.status='MCPD_REJECTED',
   ({target})=>target.verdict='REVIEW',
   ({target})=>target.rollback=0,
   ({target})=>target.nativeRecovery.method='verify-only',
   ({target})=>target.nativeRecovery.objects++,
   ({target})=>target.sources=[],
   ({source})=>source.findings.push('ASM_DISABLED')
 ]){
   const {cases,inputs,links}=fixtures();
   const [id,key]=[...links].at(-2);
   mutate({cases,inputs,id,key,source:cases.get(id),target:cases.get(key)});
   assert.throws(()=>asmCorrections(cases,inputs),assert.AssertionError);
   assert.ok([...cases.values()].every(item=>item.correction===undefined));
 }
});
