import test from 'node:test';
import assert from 'node:assert/strict';
import {familyComparisonAudit} from '../scripts/rc91-family-comparison-audit.mjs';
import {verifyProvisioningDelta} from '../scripts/rc91-asm-provisioning-audit.mjs';

test('every refused family control has its exact recorded counterpart on both profiles',async()=>{
 const {csv,summary}=await familyComparisonAudit();
 assert.deepEqual(summary,{
  proposals:966,
  collisions:[['controls#20','cover2#91'],['controls#22','cover2#131'],['controls#76','cover4#251']],
  diagnosticDifferences:80,observations:1938,
  profiles:{PASS:313,REVIEW:1625},risks:{BLOCK:1783,READY_FOR_REVIEW:155},
  kinds:{repair:756,example:1070,remove:112},steps:939,
  digest:'38052e1572984a4ececa4020d34e8525a7dea76d574eca6fe0817c8191116f0a',
  committedRecovery:false,deploymentEnabled:false
 });
 assert.deepEqual(await verifyProvisioningDelta(csv,'3a970d1c2df2430fdd2c8c543c54c0d2120cc6cb6c040a6964eef87749dd5b40'),
  {READY_FOR_REVIEW:21});
 const [header,...lines]=csv.trimEnd().split('\n');
 assert.equal(header.split(',').length,20);
 assert.equal(lines.length,1938);
 assert.doesNotMatch(csv,/\/Common|password|credential|[{}"@;]/i);
 for(const modules of ['asm+ltm','apm+ltm']){
  const rows=lines.map(l=>l.split(',')).filter(r=>r[6]===modules);
  assert.equal(rows.length,969);
  assert.equal(new Set(rows.map(r=>r[3])).size,966);
  assert.equal(new Set(rows.map(r=>r[15])).size,969);
  assert.equal(rows.filter(r=>r[4]==='MCPD_REJECTED').length,878);
  assert.equal(rows.filter(r=>r[4]==='SYNTAX_REJECTED').length,91);
  assert.equal(rows.filter(r=>r[10]==='2').length,6);
  assert.equal(rows.filter(r=>r[16]==='PASS').length,modules==='asm+ltm'?165:148);
  for(const row of rows){
   assert.equal(row.length,20);
   assert.deepEqual(row.slice(8,10),['FAIL','BLOCK']);
   for(const index of [2,3,7,14,15])assert.match(row[index],/^[a-f0-9]{64}$/);
   if(row[16]==='REVIEW')assert.deepEqual(row.slice(17),['BLOCK','','0']);
   else{
    assert.match(row[18],/^[a-f0-9]{64}$/);
    assert.ok(Number(row[19])>=2);
   }
  }
 }
});
