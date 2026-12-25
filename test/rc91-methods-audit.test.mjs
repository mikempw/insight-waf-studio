import test from 'node:test';
import assert from 'node:assert/strict';
import {auditMethods} from '../scripts/rc91-methods-audit.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

test('previously held HTTP method dependencies now fail against both modeled inventories',async()=>{
 await prepareFull();
 const {inspect}=editInspector(false,'merge');
 const cases={methods:[23,47],methodguard:[27,54,55],methodmore:[8,18,28,38,39]};
 for(const [part,indices] of Object.entries(cases)){
  const receipt=readReceipt(part),before=start.results.find(r=>r.part===part);
  const proposals=selectCases('rc88-full-asm-'+part);
  for(const index of indices){
   const {text,module}=proposals[index];
   const http=module.endsWith('-no-http')||module.endsWith('-unparsed');
   for(const [side,modules] of start.profiles.entries()){
    assert.equal(before.rows[side].strict[index],'R',module);
    assert.deepEqual(receipt.reports[side][index],[1,'MCPD_REJECTED',http?'01070734':'010716e5'],module);
    const tx=await inspect(modeledBaseline(modules),text);
    assert.deepEqual([tx.status,tx.change_report.decision,tx.rollback_gate.verified],['FAIL','BLOCK',false],module);
    assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code===(http?'ASM_HTTP_REQUIRED':'UNRESOLVED')&&
     f.scope?.startsWith('Modeled empty lab inventory only.')),module);
   }
  }
 }
});

test('HTTP methods, paired file verdicts, modeled checks and a frozen second trial stay separate',async()=>{
 assert.deepEqual(await auditMethods(),{
  methods:{counts:{ACCEPTED:64,MCPD_REJECTED:120,SYNTAX_REJECTED:8},priorDisagreements:0,priorUnknown:180,
   verified:64,structural:0,omissions:384,premature:320,flows:284,unresolved:72,selected:0,disabled:0,routed:212,held:256},
  methodguard:{counts:{ACCEPTED:80,MCPD_REJECTED:28,SYNTAX_REJECTED:4},priorDisagreements:0,priorUnknown:104,
   verified:66,structural:14,omissions:560,premature:480,flows:364,unresolved:88,selected:228,disabled:48,routed:0,held:64},
  methodmore:{counts:{ACCEPTED:56,MCPD_REJECTED:16,SYNTAX_REJECTED:8},priorDisagreements:0,priorUnknown:68,
   verified:56,structural:0,omissions:364,premature:308,flows:312,unresolved:56,selected:128,disabled:0,routed:128,held:48,
   blindUnknown:0,blindDisagreements:0,corrections:24}
 });
});
