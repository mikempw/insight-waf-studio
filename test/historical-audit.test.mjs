import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {audit,markdown} from './historical-audit.mjs';
import {prepare} from '../public/change-wizard.mjs';

test('all historical rejections and warnings retain a control or explicit safety block',()=>{
 const rejected=audit.filter(x=>x.source.status.endsWith('_REJECTED'));
 const warnings=audit.filter(x=>x.source.status.endsWith('_WARNING'));
 assert.equal(audit.length,290);
 assert.equal(rejected.length,283);
 assert.equal(new Set(rejected.map(({source:r})=>r.sha256??r.templateSha256)).size,257);
 assert.equal(rejected.filter(x=>x.target?.status==='ACCEPTED').length,271);
 assert.equal(rejected.filter(x=>x.target?.status==='DISCARDED').length,8);
 assert.equal(warnings.length,6);
 assert.ok(warnings.every(x=>x.target?.status==='ACCEPTED'));
 assert.deepEqual(rejected.filter(x=>x.target?.status==='LIVE_ONLY').map(x=>x.source.module+'/'+x.source.index).sort(),
   ['ilx/0','ilx/0','ilx/2','ilx/2']);
 assert.deepEqual(audit.filter(x=>!x.target).map(x=>x.source.module+'/'+x.source.index),['ilx/1']);
 assert.equal(readFileSync('HISTORICAL-CONTROLS.md','utf8').replaceAll('\r\n','\n'),markdown());
});

test('every historical rejection stays out of offline PASS, accepted repairs never hard fail',async()=>{
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
 const seen=new Set();
 for(const {source,target} of audit){
   for(const row of [source,target]){
     if(!row?.text||seen.has(row.text))continue;
     seen.add(row.text);
     await c.onmessage({data:{mode:1,strict:true,base,network:'',change:row.text,target:'17.5.1.6'}});
     const r=c.result;
     const id=row.suite+' '+row.module+' '+row.index;
     assert.equal(r.native_verified,false,id);
     if(row.status==='ACCEPTED')assert.notEqual(r.status,'FAIL',id);
     else{
       assert.notEqual(r.status,'PASS',id);
       assert.notEqual(r.forward_status,'PASS',id);
       if(row.module==='ilx')assert.ok(r.findings.some(f=>f.code==='ILX_VALIDATION_UNSAFE'),id);
     }
   }
 }
});

test('workspace and plugin commands are blocked before opening a transaction',()=>{
 for(const task of ['Workspace','Plugin']){
   const plan=prepare([{module:'ilx',task,object:'/Common/qa_lx',value:'review'}]);
   assert.ok(plan.holds.some(h=>h.includes('offline only')));
 }
 if(process.platform==='win32')return;
 const script=readFileSync('offline/src/interactive.sh','utf8');
 for(const line of ['create ilx workspace /Common/qa_lx','tmsh modify /ilx workspace /Common/qa_lx','delete ilx plugin /Common/qa_lx']){
   const r=spawnSync('/bin/bash',['-c',script+'\ninteractive_check "$1"','test',line],{encoding:'utf8',timeout:3000,env:{PATH:'/nonexistent'}});
   assert.equal(r.status,1);
   assert.equal(r.stdout.trim(),'STAGE');
   assert.equal(r.stderr,'');
 }
});

test('default certificate repair deletes only the new profile and refuses broader inverses',async()=>{
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='sys global-settings { hostname lab.example.invalid }\n';
 const text=audit.find(x=>x.source.module==='sys-file').target.text;
 const check=async(change,target='17.5.1.6')=>{
   await c.onmessage({data:{mode:1,strict:true,base,network:'',change,target}});
   return c.result;
 };
 const good=await check(text);
 assert.equal(good.generated_rollback.script,'delete ltm profile client-ssl /Common/qa_ssl_file\n');
 assert.equal(good.generated_rollback.matches_baseline,true);
 assert.equal(good.rollback_gate.verified,true);
 assert.equal(good.native_verified,false);
 for(const change of [text.replace('qa_ssl_file','clientssl'),text.replace('default.key','other.key'),
   text.replace('default.crt','other.crt'),text.replace(' }',' renegotiation disabled }')]){
   assert.notEqual((await check(change)).rollback_gate.verified,true);
 }
 assert.notEqual((await check(text,'17.5.1.5')).rollback_gate.verified,true);
});
