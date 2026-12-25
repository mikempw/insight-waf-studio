import test from 'node:test';
import assert from 'node:assert/strict';
import {auditPorts} from '../scripts/rc91-fireports-audit.mjs';

test('Paired firewall files keep strict review independent of port matching and structural undo',async()=>{
 assert.deepEqual(await auditPorts(),{
  fireports:{counts:{ACCEPTED:96,SYNTAX_REJECTED:88,MCPD_REJECTED:8},priorDisagreements:0,priorUnknown:192,
   structural:96,omissions:440,premature:104,flows:432,unresolved:128,drops:144},
  firefix:{counts:{ACCEPTED:96,SYNTAX_REJECTED:32},priorDisagreements:0,priorUnknown:124,
   structural:96,omissions:432,premature:96,flows:400,unresolved:112,drops:92}
 });
});
