import assert from 'node:assert/strict';
import test from 'node:test';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import {reviewReplay} from '../scripts/rc88-review-replay.mjs';

const result=await reviewReplay();

test('all 73 review IDs match their historical VE records without converting an offline hold to acceptance',()=>{
 assert.deepEqual(result.totals,{historicalAccepted:73,literal:70,templates:3,sameProfileRepeat:52,
  sameProfileLiteralRepeat:50,strictReview:73,structuralOnly:66});
 assert.equal(new Set(result.cases.map(c=>c.proposalSha256)).size,67);
 assert.equal(new Set(result.cases.map(c=>c.modules+'/'+c.proposalSha256)).size,73);
 assert.equal(result.status,'HOLD');
 for(const key of ['freshDeviceEvidence','rollbackVerified','deploymentEnabled'])assert.equal(result[key],false);
 for(const [i,c] of result.cases.entries()){
  const hit=lookupMcpd(c);
  assert.equal(i+1,c.case);
  assert.equal(hit.exact,!c.template);
  assert.equal(c.historical,'ACCEPTED');
  assert.equal(c.strict,'REVIEW');
  assert.equal(c.rollbackVerified,false);
  assert.equal(c.status,'HOLD');
  assert.equal(c.sameProfile,c.repeatProfiles.includes(c.modules));
  if(c.structuralInverseSha256)assert.match(c.structuralInverseSha256,/^[a-f0-9]{64}$/);
  assert.equal(lookupMcpd({...c,baselineSha256:'0'.repeat(64)}),null);
 }
 assert.doesNotMatch(JSON.stringify(result),/@EPHEMERAL@|admin-dn|cn=reader|192\.0\.2\.|\/Common\/|delete ltm/i);
});

test('LDAP replay distinguishes template identities, original profiles and validation-only repeat coverage',()=>{
 const records=result.cases.filter(c=>c.template);
 assert.equal(new Set(records.map(c=>c.proposalSha256)).size,1);
 assert.deepEqual(result.templates.map(({modules,source,sameProfile})=>[modules,source,sameProfile]),[
  ['apm,ltm','rc29-apm-controls #10',true],['apm,asm,ltm','rc41-mixed #3',false],
  ['asm,ltm','rc41-primary #2',true]]);
 for(const item of result.templates){
  const row=records.find(c=>c.case===item.case);
  assert.ok(row.references.includes(item.source));
  assert.equal(lookupMcpd(row).decision,'TEMPLATE');
 }
});

test('a stale index cannot supply an appliance outcome for another replay baseline',async()=>{
 await assert.rejects(reviewReplay(query=>({...lookupMcpd(query),baselineSha256:'0'.repeat(64)})),
  {code:'ERR_ASSERTION'});
});
