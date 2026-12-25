import test from 'node:test';
import assert from 'node:assert/strict';
import {translationAudit} from '../scripts/rc91-translation-audit.mjs';

test('every paired translation and persistence refusal has its own recorded comparison and scoped inverse',async()=>{
 const {summary}=await translationAudit();
 assert.deepEqual(summary,{
  rejected:146,profiles:{PASS:223,REVIEW:69},distinctInverses:159,steps:937,
  digest:'cdb3b95d5ccfec725af2626b4a07d84801a4e964ac2f0651caba9b1f8c7a1668',
  committedRecovery:false,deploymentEnabled:false
 });
});
