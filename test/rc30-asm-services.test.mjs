import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {parseCorpus} from './ve-corpus.mjs';
import {asmMatrix,controls} from './rc30-asm-services.mjs';

const cases=new Map(asmMatrix.map(r=>[r.module,r.text]));
test('ASM declarations vary lifecycle, enforcement, learning and attachment independently',()=>{
 assert.equal(cases.size,50);
 assert.equal(new Set(asmMatrix.map(r=>r.sha256)).size,cases.size);
 for(const active of ['active','inactive'])for(const blocking of ['enabled','disabled'])for(const builder of ['enabled','disabled']){
   const prefix=['asm',active,blocking,builder].join('/')+'/';
   const declaration=cases.get(prefix+'declaration');
   assert.equal(declaration,'asm policy /Common/qa_guard { '+active+' policy-type security blocking-mode '+blocking+' policy-builder '+builder+' encoding utf-8 }\n');
   for(const transport of ['https','http'])for(const log of ['quiet','log']){
     const body=cases.get(prefix+transport+'/'+log);
     assert.ok(body.startsWith(declaration));
     assert.equal(body.includes('/Common/clientssl'),transport==='https');
     assert.equal(body.includes('security-log-profiles'),log==='log');
     assert.match(body,/asm enable policy \/Common\/qa_guard /);
     assert.match(body,/policies \{ \/Common\/qa_enforce /);
   }
 }
});

const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
async function check(change,target='17.5.1.6'){
 c.result=null;
 await c.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',target,change}});
 assert.equal(c.result.native_verified,false);
 assert.notEqual(c.result.status,'PASS');
 assert.equal(c.result.rollback_gate.verified,false);
 return c.result;
}

test('ASM static verification never grants enforcement or deployment assurance',async()=>{
 for(const {module,text} of asmMatrix){
   const {findings}=await check(text);
   assert.ok(findings.some(f=>f.code==='ROLLBACK_REQUIRED'),module);
   if(!module.endsWith('/declaration')){
     assert.ok(findings.some(f=>f.code==='LTM_POLICY_SCOPE'),module);
     assert.equal(findings.some(f=>f.code==='ASM_ASSOCIATION'),module.startsWith('asm/inactive/'),module);
   }
 }
});

test('ASM attachment controls differ by exactly one prerequisite',async()=>{
 const replacements={
   policy:['asm enable policy /Common/qa_missing','asm enable policy /Common/qa_guard','UNRESOLVED'],
   binding:['policies { /Common/qa_missing','policies { /Common/qa_enforce','UNRESOLVED'],
   http:['/Common/tcp { } ','/Common/tcp { } /Common/http { } ','ASM_HTTP_REQUIRED'],
   websecurity:['profiles { /Common/tcp','profiles { /Common/websecurity { } /Common/tcp','ASM_WEBSECURITY'],
   log:['/Common/qa_missing','/Common/Log illegal requests','ASM_LOG_REFERENCE']
 };
 assert.equal(controls.length,10);
 for(const {bad,good} of controls){
   const {module,text}=asmMatrix[bad];
   const [from,to,code]=replacements[module.split('missing-')[1]];
   assert.equal(text.replace(from,to),asmMatrix[good].text,module);
   assert.ok((await check(text)).findings.some(f=>f.code===code),module);
 }
});

test('ASM native syntax outcomes stay bound to every input and accepted repair',()=>{
 const observed=scope=>{
   const record=JSON.parse(readFileSync('test/rc30-'+scope+'.json','utf8'));
   const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
   assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),scope),record);
   assert.deepEqual(record.provisioned,['asm','gtm','ltm']);
   return record.rows;
 };
 const rows=observed('asm-services');
 const repeat=observed('asm-retests');
 assert.equal(rows.length,50);
 assert.deepEqual(repeat,[rows[7],rows[14]]);
 for(const [i,r] of rows.entries()){
   const control=controls.find(c=>c.bad===i);
   if(!control){
     assert.equal(r.status,'ACCEPTED',r.module);
     continue;
   }
   const field=r.module.split('missing-')[1];
   const code={websecurity:'010716d9',http:'01070309'}[field]??'01020036';
   assert.equal(r.status,'MCPD_REJECTED',r.module);
   assert.deepEqual(r.codes,[code],r.module);
   assert.ok(repeat.some(c=>c.sha256===rows[control.good].sha256&&c.status==='ACCEPTED'));
 }
});

test('ASM log profile diagnostics distinguish native controls from custom references without granting approval',async()=>{
 const text=asmMatrix[14].text;
 const codes=async(input,target)=>(await check(input,target)).findings.map(f=>f.code);
 assert.ok((await codes(text)).includes('ASM_LOG_REVIEW'));
 const custom=text.replace('/Common/Log illegal requests','/Tenant/custom');
 assert.ok((await codes(custom)).includes('ASM_LOG_REFERENCE'));
 assert.equal((await check(custom)).status,'REVIEW');
 assert.ok(!(await codes(custom,'17.5.1.5')).includes('ASM_LOG_REFERENCE'));
 assert.ok(!(await codes(asmMatrix[17].text)).includes('ASM_LOG_REVIEW'));
});

test('isolated ASM rejection kept QATEST off both origins despite HTTP 200 and restored all stages',()=>{
 const evidence=JSON.parse(readFileSync('test/rc30-asm-traffic.json','utf8'));
 assert.deepEqual(evidence,{
   result:'INSPECTED',samples:['GET 200 QATEST 200 BLOCKED GET 200 WAF_PASS'],
   restored:true,stages:12,originMethods:['GET','GET'],proposalVerified:false
 });
});
