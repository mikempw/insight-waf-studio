import assert from 'node:assert/strict';
import test from 'node:test';
import {auditCookieProfiles} from '../scripts/rc91-cookie-audit.mjs';

test('cookie files have paired forward decisions, same-service comparisons and independent inverse checks',async()=>{
 const {cookieprofile,cookielimits,cookiemore}=await auditCookieProfiles();
 assert.deepEqual(cookieprofile,{
  counts:{ACCEPTED:104,MCPD_REJECTED:44,INPUT_REJECTED:24,SYNTAX_REJECTED:20},
  originalErrors:16,originalFalsePasses:16,originalUnknown:32,modeled:96,structural:8,
  alternatives:88,omissions:520,premature:416,configured:80
 });
 assert.deepEqual(cookielimits,{
  counts:{ACCEPTED:48,INPUT_REJECTED:6,MCPD_REJECTED:6},
  originalErrors:10,originalFalsePasses:10,originalUnknown:2,modeled:34,structural:14,
  alternatives:12,omissions:240,premature:192,configured:34
 });
 assert.deepEqual(cookiemore,{
  counts:{ACCEPTED:56,INPUT_REJECTED:12,MCPD_REJECTED:20,SYNTAX_REJECTED:16},
  originalErrors:16,originalFalsePasses:16,originalUnknown:12,modeled:56,structural:0,
  alternatives:48,omissions:280,premature:224,configured:56,blindUnknown:0,blindDisagreements:0
 });
});
