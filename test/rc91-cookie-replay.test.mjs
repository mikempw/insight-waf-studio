import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {cookieIndex} from '../scripts/rc91-cookie-index.mjs';
import {auditCookieBatches} from '../scripts/rc91-cookie-recovery.mjs';
import {cookieBatches} from './rc91-cookie-batches.mjs';
import {pairedCookie,tmshForecast,labBase} from '../public/rc91-tmsh.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

test('the exact cookie transcripts require matching paired observations, command order and labels',async()=>{
 const raw=readFileSync('test/rc91-ve-fpcookie.json','utf8').replaceAll('\r\n','\n');
 const {source}=cookieIndex(raw);
 assert.equal(readFileSync('public/rc91-cookie-data.mjs','utf8').replaceAll('\r\n','\n'),source);
 assert.throws(()=>cookieIndex(raw.replace('MCPD_REJECTED','ACCEPTED')));
 const {inspect}=editInspector(false);
 let accepted=0,rejected=0;
 for(const {id,commands} of cookieBatches()){
  const text=commands.join('\n'),record=await pairedCookie(text);
  assert.equal(record.id,id);
  assert.ok(record.cookieTrial&&record.validationOnly&&!record.eligible&&!record.nativeVerified&&!record.deploymentEnabled&&!record.rollbackVerified);
  const changed=text.replace('/Common/qa_','/Common/different_');
  assert.equal(await pairedCookie(changed),null);
  const tx=await inspect(labBase,text);
  assert.equal(await tmshForecast(tx,labBase,changed,inspect),'UNKNOWN');
  if(record.bucket==='A'){
   assert.equal(record.alternative,null);
   accepted++;
  }else{
   assert.equal(record.bucket,'R');
   const alt=await pairedCookie(record.alternative);
   assert.equal(alt.bucket,'A');
   assert.equal(alt.id.split('-')[0],id.split('-')[0]);
   rejected++;
  }
 }
 assert.deepEqual([accepted,rejected],[20,8]);
});
test('cookie validation cannot distinguish an incorrect inverse from an intentional edit without prior state',async()=>{
 const result=await auditCookieBatches();
 assert.equal(result.accepted,40);
 assert.equal(result.rejected,16);
 assert.equal(result.abstained,4);
 assert.equal(result.originalErrors,0);
 assert.equal(result.restored,20);
 assert.equal(result.premature,12);
 assert.equal(result.omissions,140);
 assert.equal(result.wrongTargets,4);
 assert.equal(result.wrongOffsetBlocked,true);
 assert.ok(!result.trafficBound&&!result.deploymentEnabled);
});
