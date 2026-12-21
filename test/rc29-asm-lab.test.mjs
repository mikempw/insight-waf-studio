import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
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
   assert.equal(c.result.manual_rollback.matches_baseline,true);
   assert.equal(c.result.rollback_gate.verified,false);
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
