import test from 'node:test';
import assert from 'node:assert/strict';
import {auditMethods} from '../scripts/rc91-methods-audit.mjs';

test('HTTP methods, paired file verdicts, modeled checks and a frozen second trial stay separate',async()=>{
 assert.deepEqual(await auditMethods(),{
  methods:{counts:{ACCEPTED:64,MCPD_REJECTED:120,SYNTAX_REJECTED:8},priorDisagreements:0,priorUnknown:180,
   structural:64,omissions:384,premature:320,flows:284,unresolved:72,selected:0,disabled:0,routed:212,held:256},
  methodguard:{counts:{ACCEPTED:80,MCPD_REJECTED:28,SYNTAX_REJECTED:4},priorDisagreements:0,priorUnknown:104,
   structural:80,omissions:560,premature:480,flows:364,unresolved:88,selected:228,disabled:48,routed:0,held:64},
  methodmore:{counts:{ACCEPTED:56,MCPD_REJECTED:16,SYNTAX_REJECTED:8},priorDisagreements:0,priorUnknown:68,
   structural:56,omissions:364,premature:308,flows:312,unresolved:56,selected:128,disabled:0,routed:128,held:48,
   blindUnknown:0,blindDisagreements:0,corrections:24}
 });
});
