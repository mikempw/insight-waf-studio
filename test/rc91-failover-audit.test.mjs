import assert from 'node:assert/strict';
import test from 'node:test';
import {auditFailover} from '../scripts/rc91-failover-audit.mjs';

test('two-site DNS models keep file acceptance, historical answers and synthetic states separate',async()=>{
 assert.deepEqual(await auditFailover(),{
  history:{phases:3,replies:24,counterexamples:4,proposalVerified:false,liveTraffic:false},
  failover:{counts:{ACCEPTED:72,MCPD_REJECTED:42,SYNTAX_REJECTED:12,INPUT_REJECTED:6},
   priorUnknown:24,priorDisagreements:0,structural:72,omissions:912,premature:354,
   candidates:180,down:60,unresolved:204,blocked:120},
  failmore:{counts:{ACCEPTED:30,MCPD_REJECTED:18,SYNTAX_REJECTED:12},priorUnknown:18,priorDisagreements:0,
   structural:30,omissions:386,premature:150,candidates:144,down:48,unresolved:108,blocked:60,
   blindUnknown:0,blindDisagreements:0,corrections:30}
 });
});
