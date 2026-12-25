import test from 'node:test';
import assert from 'node:assert/strict';
import {translationAudit} from '../scripts/rc91-translation-audit.mjs';

test('every paired translation and persistence refusal has its own recorded comparison and scoped inverse',async()=>{
 const {summary}=await translationAudit();
 assert.deepEqual(summary,{
  rejected:146,profiles:{PASS:223,REVIEW:69},distinctInverses:159,steps:937,
  digest:'fd5d60954cb4484e5ea1d0c4e9c501fdc3d5a6bedfa0ae098c0149dcb31ec1a1',
  committedRecovery:false,deploymentEnabled:false
 });
});
