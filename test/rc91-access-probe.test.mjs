import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readObservation,comparePart,predict} from '../scripts/rc91-matrix.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import {accessprobeCases} from './rc91-accessprobe-cases.mjs';
import {accessCases} from './rc91-access-cases.mjs';

test('default log warnings apply only on the three pinned no-log probe inputs',async()=>{
 await prepareFull();
 const cases=accessprobeCases();
 assert.equal(new Set([...cases,...accessCases()].map(c=>c.sha256)).size,123);
 const noLog=cases.filter(c=>c.text.includes('apm profile access ')&&!c.text.includes('log-settings')).map(c=>c.index);
 assert.deepEqual(noLog,[19,39,59]);
 const encode=warn=>cases.map(c=>c.sha256+' 0 '+(warn.includes(c.index)?'APM_LOG_WARNING':'ACCEPTED')).join('\n')+'\nUNCHANGED\n';
 for(const key of ['rc88-full-apm-accessprobe','rc88-full-asm-accessprobe']){
  assert.equal(parseCorpus(encode(noLog),key).rows.filter(r=>r.status==='APM_LOG_WARNING').length,3);
  for(const i of [0,1,17,18,20,37,38,40,57,58])assert.throws(()=>parseCorpus(encode([i]),key),/Unexpected access warning/);
 }
});
test('independent service sample retains the first APM profile blind spots and rechecks both baselines',async()=>{
 const part='accessprobe',record=await readObservation(part);
 const text=readFileSync('test/rc91-accessprobe-plan.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(text).digest('hex'),'47f051c842f09547ac0a913a28e0ec6051ae7edc50a7d23fb9b72063ef64f88d');
 const prior=comparePart(JSON.parse(text).results[0],record);
 assert.equal(prior.unknown.length,48);
 assert.ok(prior.unknown.every(row=>row[1]===1));
 assert.equal(prior.disagreements.length,0);
 const current=(await predict([part])).results[0];
 assert.deepEqual(comparePart(current,record),{
  counts:{ACCEPTED:54,MCPD_REJECTED:60,APM_LOG_WARNING:6},unknown:[],disagreements:[],strictConflicts:[]
 });
 for(const rows of record.reports){
  for(const [index,{module}] of accessprobeCases().entries()){
   const key=module.split('-probe-')[1],row=rows[index];
   // Each service group has an independently accepted unmodified comparison.
   if(row[1]!=='ACCEPTED')assert.equal(rows[index-index%20][1],'ACCEPTED');
   if(key==='no-log')assert.deepEqual(row,[0,'APM_LOG_WARNING']);
   if(key==='wrong-start')assert.deepEqual(row,[1,'MCPD_REJECTED','01071130']);
   if(key==='wrong-ending')assert.deepEqual(row,[1,'MCPD_REJECTED','01071925']);
  }
 }
 for(const [p,row] of current.rows.entries()){
  assert.equal(row.strict.length,60);
  for(const {index,module} of accessprobeCases()){
   const decision=record.reports[p][index][1];
   assert.ok(['ACCEPTED','APM_LOG_WARNING','MCPD_REJECTED'].includes(decision));
   const pass=p===1&&index<40&&[0,2,3,4,5,6,7,8,9].includes(index%20);
   if(pass)assert.equal(decision,'ACCEPTED',module);
   assert.equal(row.strict[index],decision==='MCPD_REJECTED'?'F':pass?'P':'R',module);
  }
 }
});
