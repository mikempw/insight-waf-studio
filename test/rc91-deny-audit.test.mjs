import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {denyAudit,matchRepeat} from '../scripts/rc91-deny-audit.mjs';

const digest=text=>createHash('sha256').update(text).digest('hex');
const read=path=>readFileSync('test/'+path,'utf8').replaceAll('\r\n','\n');
const receipts=read('rc91-ve-deny-waf.json');

test('repeat observations bind both original module profiles and every outcome',()=>{
 assert.equal(digest(receipts),'bcd990f3b196a2f6422a2a5bb3f1fa0925824ae986e6cba554ca2ad5f7db7d0e');
 const records=JSON.parse(receipts);
 for(const r of records){
  const prior=JSON.parse(read('rc91-ve-matrix-'+r.part+'.json'));
  matchRepeat(prior,r);
  for(const edit of [
   x=>x.profiles.reverse(),x=>x.unchanged=false,x=>x.validationOnly=false,
   x=>x.quarantines=1,x=>x.rollbackVerified=true,x=>x.deploymentEnabled=true,
   x=>x.evidence=prior.evidence,x=>x.started=prior.started,x=>x.engine='0'.repeat(64),
   x=>x.inputs='1'.repeat(64),x=>x.reports[0].pop(),x=>x.reports[1].reverse(),
   x=>x.reports[0].find(row=>row[1]==='MCPD_REJECTED')[2]='00000000'
  ]){
   const invalid=structuredClone(r);
   edit(invalid);
   assert.throws(()=>matchRepeat(prior,invalid));
  }
 }
});

test('all refusals, warnings and unresolved logout references have a separate blocked comparison',async()=>{
 const {csv,summary}=await denyAudit();
 assert.deepEqual(summary,{accepted:56,rejected:120,warnings:3,missingGroup:3,comparisons:126,
  distinctAlternatives:8,commands:88,digest:'ab04fa7ee0ff7ab9dc6d532e77becb05b3326674ab74afa1e61757f4d5eebb75',
  deploymentEnabled:false,committedRecovery:false,freshDeviceChecks:0});
 const rows=csv.trim().split('\n').slice(1);
 assert.equal(rows.length,126);
 assert.equal(new Set(rows.map(line=>line.split(',')[2])).size,126);
 assert.ok(rows.every(line=>line.endsWith(',APM_PAIR,BLOCK')));
 assert.doesNotMatch(csv,/\/Common\/|password|credential/i);
});
