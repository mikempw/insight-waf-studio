import test from 'node:test';
import assert from 'node:assert/strict';
import {auditFlags} from '../scripts/rc91-adminflags-audit.mjs';

test('Paired file status, traffic and every omitted inverse stay independent across both model profiles',async()=>{
 const audit=await auditFlags();
 assert.deepEqual(audit,{
  adminflags:{counts:{ACCEPTED:96,SYNTAX_REJECTED:8},priorDisagreements:4,priorUnknown:36,
   restored:96,runtimeBlocks:40,omissions:384,noCandidates:8},
  statuswords:{counts:{ACCEPTED:48,SYNTAX_REJECTED:56},priorDisagreements:12,priorUnknown:48,
   restored:48,runtimeBlocks:24,omissions:192,noCandidates:0}
 });
});
