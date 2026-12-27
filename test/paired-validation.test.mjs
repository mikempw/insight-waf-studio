import test from 'node:test';
import assert from 'node:assert/strict';
import {checkPair} from '../scripts/paired-validation.mjs';
import {createHash} from 'node:crypto';

test('synthetic paired evidence rejects stale, swapped, unknown and false-positive predictions',()=>{
 const profiles=['asm,ltm','apm,ltm'],base={part:'waf',inputs:'b'.repeat(64),version:'17.5.1.6',build:'0.0.25',
  unchanged:true,result:'OBSERVED',validationOnly:true,deploymentEnabled:false};
 const reference={...base,profiles:profiles.map(modules=>({modules})),reports:profiles.map(()=>[
  [0,'ACCEPTED'],[1,'MCPD_REJECTED','00000001'],[0,'ACCEPTED']]),finished:100};
 const receipt={...base,profiles,status:'MATCH',mode:'verify-merge',mismatches:[],rollbackVerified:false,
  started:101,finished:102,evidence:'e'.repeat(64),summaries:profiles.map((modules,i)=>({
   modules,observations:3,counts:{ACCEPTED:2,MCPD_REJECTED:1},
   digest:createHash('sha256').update(JSON.stringify(reference.reports[i])).digest('hex')
  }))};
 const forecast={...base,rows:profiles.map(()=>({strict:'PFR',forecast:'ARA'}))};
 const values=checkPair(forecast,receipt,reference);
 assert.equal(values.length,2);
 for(const row of values){
  assert.equal(row.strictPass,1);assert.equal(row.strictReview,1);assert.equal(row.rejected,1);
  assert.equal(row.acceptedWithoutStrictPass,1);
 }
 for(const mutate of [
  (f,r)=>r.started=50,(f,r)=>r.profiles.reverse(),(f,r)=>r.summaries[1].digest='f'.repeat(64),
  (f,r)=>r.summaries[0].counts.ACCEPTED++,(f,r)=>r.deploymentEnabled=true,
  (f,r)=>r.rollbackVerified=true,(f,r)=>r.unchanged=false,(f,r)=>r.status='MISMATCH',
  f=>f.rows[0].forecast='AAA',f=>f.rows[1].strict='PPR',f=>f.rows[1].forecast='?RA'
 ]){
  const a=structuredClone(forecast),b=structuredClone(receipt);
  mutate(a,b);assert.throws(()=>checkPair(a,b,reference));
 }
});
