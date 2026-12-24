import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {bound} from './rc29-service.mjs';
import {parseCorpus} from './ve-corpus.mjs';
import {declaration,labRecovery,rollback,stages} from './rc29-asm-lab.mjs';

test('ASM lab keeps the missing websecurity rejection paired with the native correction',async()=>{
 const observed=parseCorpus([
   '2cdcd346f49522fde243981462928360313d1b3eae32d81fc7d6b7e128e2a783 1 MCPD_REJECTED 010716d9',
   '3c4cd6c374e4767c9239be136cbe2bb33de4ea91c155ad0b404bb672924b5b47 0 ACCEPTED',
   'UNCHANGED'
 ].join('\n'),'asm-lab');
 assert.equal(observed.rows[1].status,'ACCEPTED');
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 for(const missing of [true,false]){
   const change=missing?declaration.replace(' /Common/websecurity { context all }',''):declaration;
   const base='sys global-settings { hostname lab.example.invalid }\n';
   await c.onmessage({data:{mode:9,strict:true,base,network:'',change,target:observed.version+'\n'+rollback.join('\n')}});
   assert.equal(c.result.findings.some(f=>f.code==='ASM_WEBSECURITY'),missing);
   if(missing){
     assert.equal(c.result.status,'FAIL');
     assert.ok(c.result.findings.some(f=>f.code==='ASM_BINDING_PROFILE'));
     assert.equal(c.result.manual_rollback.status,'NOT_RUN');
   }else{
     assert.equal(c.result.status,'PASS');
     assert.equal(c.result.manual_rollback.status,'PASS');
     assert.equal(c.result.manual_rollback.matches_baseline,true);
   }
   assert.equal(c.result.rollback_gate.verified,!missing);
   assert.equal(c.result.native_verified,false);
 }
});

test('ASM cleanup removes the correct form of a policy at each publication boundary',()=>{
 const table=labRecovery();
 assert.equal(table.length,stages.length+1);
 assert.deepEqual(table[0],[]);
 assert.deepEqual(table[3],['delete ltm policy /Common/Drafts/qa_bind','delete asm policy /Common/qa_waf']);
 assert.deepEqual(table[4],['delete ltm policy /Common/qa_bind','delete asm policy /Common/qa_waf']);
 assert.deepEqual(table.at(-1),rollback);
});

test('every missing HTTP association is paired with its native positive control',async()=>{
 const record=JSON.parse(readFileSync('test/rc29-bound.json','utf8'));
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'bound'),record);
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='sys global-settings { hostname lab.example.invalid }\n';
 for(const [i,{module,text}] of bound.cases.entries()){
   const row=record.rows[i];
   const missing=module.includes('/nohttp/');
   if(missing){
     assert.equal(row.status,'MCPD_REJECTED');
     assert.deepEqual(row.codes,[module.startsWith('bound/cookie/')?'01070309':'01070734']);
     const corrected=module.replace('/nohttp/','/http/');
     const j=bound.cases.findIndex(x=>x.module===corrected);
     assert.equal(record.rows[j].status,'ACCEPTED');
     assert.equal(bound.cases[j].text.replace('/Common/http { } ',''),text);
   }else assert.equal(row.status,'ACCEPTED');
   await c.onmessage({data:{mode:1,strict:true,base,network:'',change:text,target:record.version}});
   assert.equal(c.result.findings.some(f=>f.code==='ASM_HTTP_REQUIRED'),missing,module);
   assert.equal(c.result.native_verified,false);
   assert.equal(c.result.rollback_gate.verified,!missing,module);
   assert.equal(c.result.status,missing?'FAIL':'PASS',module);
   if(!missing)assert.equal(c.result.generated_rollback.matches_baseline,true,module);
 }
});
