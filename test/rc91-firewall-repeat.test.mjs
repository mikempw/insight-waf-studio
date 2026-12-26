// Keep the 499 replay inputs disjoint from the canonical catalogue tally.
// Recompute model decisions before opening either live receipt.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fullForecast} from './rc88-full-trial.mjs';
import {selectCases} from './ve-corpus.mjs';
import {checkRecorded} from '../scripts/rc88-predict.mjs';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {predict,supportedParts,comparePart} from '../scripts/rc91-matrix.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const engine='873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7';
const parts=['fwattached','fwother'];

test('firewall recheck compares only the existing accepted files and refused controls',async()=>{
 const plan=await predict(parts,process.env.RC91_NATIVE_REPLAY==='1');
 const frozen=JSON.parse(readFileSync(new URL('rc91-firewall-repeat-plan.json',import.meta.url),'utf8'));
 assert.equal(hash(JSON.stringify(frozen)),'239f96e66950b8d484c163838fcfbadd0d130cf7d0632ad563bbf25c2749a84c');
 // Keep the exact forecast from before the appliance run. Both new workers
 // must reproduce every row without borrowing the archived worker identity.
 assert.equal(plan.strict,'d217d2c27c106a884d8602011edc3c22ae07c46f6583da7292e48bc2b7bfc98e');
 assert.equal(plan.worker,'8375b838efb5707de7a2d491b1fd912faaf18f4baf93aa0c21016c3153889b12');
 assert.deepEqual(plan.profiles,frozen.profiles);
 assert.deepEqual(plan.results,frozen.results);
 const raw=readFileSync(new URL('rc91-ve-firewall-repeat.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'88e2941288da6db75c136b3cfe64ba985d9e507dd1a8e3a9d3cb051bec95943f');
 const records=JSON.parse(raw);
 assert.deepEqual(Object.keys(records),parts);
 const prior=new Map();
 for(const {part} of start.results){
  const group=selectCases('rc88-full-asm-'+part);
  if(!group.some(r=>/^security firewall /m.test(r.text)))continue;
  const receipt=readReceipt(part);
  for(const [i,{text,sha256}] of group.entries()){
   if(!/^security firewall /m.test(text)||/^gtm |^sys provision sslo /m.test(text))continue;
   const rows=receipt.reports.map(r=>r[i]);
   if(rows.every(([exit,result])=>exit===0&&result==='ACCEPTED')||part==='firewall'||part==='filter'){
    assert.equal(hash(text),sha256);
    prior.set(sha256,{rows,finished:receipt.finished});
   }
  }
 }
 assert.equal(prior.size,499);
 const totals={};
 let last=0;
 for(const prediction of plan.results){
  const {part,rows}=prediction,record=records[part];
  assert.ok(!supportedParts.includes(part));
  const ref=await fullForecast(part);
  checkRecorded(record,engine,ref);
  assert.ok(record.started>last&&record.finished<=Date.now());
  last=record.finished;
  const {unknown,disagreements,strictConflicts}=comparePart(prediction,record);
  assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
  const fixtures=selectCases('rc88-full-asm-'+part);
  assert.equal(fixtures.length,part==='fwattached'?250:249);
  for(const [i,{sha256,text}] of fixtures.entries()){
   const item=prior.get(sha256);
   assert.ok(item&&item.finished<record.started);
   prior.delete(sha256);
   assert.equal(hash(text),sha256);
   for(const [side,group] of record.reports.entries()){
    const outcome=group[i][1],accepted=outcome==='ACCEPTED';
    assert.deepEqual(group[i],item.rows[side],part+'/'+i+' '+side);
    assert.equal(part==='fwattached',accepted&&/fw-(enforced|staged)-policy/.test(text));
    assert.equal(rows[side].strict[i],accepted?'R':'F');
    totals[outcome]=(totals[outcome]??0)+1;
   }
  }
  for(const field of ['unchanged','validationOnly','rollbackVerified','serviceRecoveryVerified','deploymentEnabled'])
   assert.throws(()=>checkRecorded({...record,[field]:!record[field]},engine,ref));
 }
 assert.equal(prior.size,0);
 assert.deepEqual(totals,{ACCEPTED:796,MCPD_REJECTED:28,SYNTAX_REJECTED:174});
});
