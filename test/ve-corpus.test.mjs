import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {cases,parseCorpus} from './ve-corpus.mjs';

const record=JSON.parse(readFileSync('test/ve-verdicts.json','utf8'));
const transcript=rows=>rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' ')).concat('UNCHANGED').join('\n');

test('native merge evidence requires an ordered, unchanged, digest-bound capture',()=>{
 const raw=transcript(record.rows);
 assert.deepEqual(parseCorpus(raw),record);
 assert.equal(new Set(cases.map(c=>c.module)).size,27);
 for(const bad of [raw.replace('UNCHANGED','CHANGED'),raw.slice(1),raw.split('\n').slice(1).join('\n'),
     raw.replace('0 ACCEPTED','1 ACCEPTED'),raw.replace('0 ACCEPTED','0 PASS'),raw+'\nextra']){
   assert.throws(()=>parseCorpus(bad));
 }
});

test('bundled verifier never passes a native rejection and cites the observed message for calibrated findings',async()=>{
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 const calibrated=new Set(['ltm:1','net:1','ssl:1','irules:1','ltm-dns:1','cm:1','analytics:0','gtm:2','apm:0','apm:1','apm:4','afm:1','urldb:2']);
 for(const [i,{text,module,index}] of cases.entries()){
   const row=record.rows[i];
   const label=module+' '+index;
   await context.onmessage({data:{mode:1,strict:true,base:'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n',
     change:text,network:'',target:record.version}});
   const r=context.result;
   assert.ok(['PASS','REVIEW','FAIL'].includes(r.forward_status),label);
   if(row.status!=='ACCEPTED'){
     assert.notEqual(r.forward_status,'PASS',label);
     assert.notEqual(r.status,'PASS',label);
   }
   if(module==='lc'&&index<2){
     assert.equal(row.status,'INPUT_REJECTED');
     assert.ok(r.findings.some(f=>f.code===['LINK_DATACENTER','LINK_ROUTER_ADDRESSES'][index]));
   }
   if(module==='cgnat')assert.equal(r.findings.some(f=>f.code==='LSN_MEMBER_BLOCK'),index===0);
   const ids=r.findings.filter(f=>f.f5_reference?.build===record.build).map(f=>f.f5_reference.message_id);
   for(const id of ids)assert.ok(row.codes.includes(id),label+' '+id);
   if(calibrated.has(module+':'+index)){
     assert.equal(row.status,'MCPD_REJECTED',label);
     assert.deepEqual([...ids],row.codes,label);
   }
 }
});

test('provisioned observations retain scope, unchanged snapshots and native verdicts',()=>{
 const enabled=JSON.parse(readFileSync('test/ve-enabled.json','utf8'));
 assert.equal(enabled.length,30);
 assert.equal(new Set(enabled.map(r=>r.module)).size,13);
 assert.equal(new Set(enabled.map(r=>r.sha256)).size,30);
 for(const {module,index,sha256,version,build,mode,provisioned,exit,status,codes,unchanged} of enabled){
   assert.deepEqual([version,build,mode,unchanged],[record.version,record.build,record.mode,true]);
   assert.deepEqual(provisioned,['asm','ltm',module].sort());
   if(module==='ilx'&&index===1){
     assert.equal(status,'INCONCLUSIVE');
     assert.ok(!cases.some(c=>c.sha256===sha256));
     continue;
   }
   const baseline=record.rows.find(r=>r.module===module&&r.index===index);
   assert.deepEqual({module,index,sha256,exit,status,codes},baseline);
 }
});
