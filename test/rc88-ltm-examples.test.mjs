import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {ltmExamples} from '../public/rc88-ltm-examples.mjs';
import {expectedPredictions} from './rc88-prediction-trial.mjs';
import {selectCases} from './ve-corpus.mjs';
import {repairs} from './ltm-repairs.mjs';

test('public examples preserve every fixed declaration and expected MCPD verdict for both profiles',()=>{
 assert.ok(Object.isFrozen(ltmExamples));
 assert.equal(ltmExamples.length,11);
 assert.equal(new Set(ltmExamples.map(r=>r.name)).size,11);
 for(const [i,{rows}] of expectedPredictions().entries()){
  const inputs=selectCases(['rc88-predict-asm','rc88-predict-apm'][i]);
  assert.equal(rows.length,ltmExamples.length);
  for(const [j,r] of ltmExamples.entries()){
   assert.ok(Object.isFrozen(r));
   assert.ok(r.name.trim()&&r.explanation.trim());
   assert.equal(r.text,inputs[j].text);
   assert.equal(createHash('sha256').update(r.text).digest('hex'),r.sha256);
   assert.equal(r.sha256,rows[j].sha256);
   assert.equal(r.status,rows[j].status);
   assert.equal(r.code,rows[j].codes[0]??null);
  }
 }
});

test('all six corrections resolve directly to the five exact accepted alternatives',()=>{
 const fixes=new Set(),rejected=ltmExamples.filter(r=>r.status==='MCPD_REJECTED');
 assert.equal(rejected.length,6);
 for(const row of rejected){
  assert.ok(Number.isSafeInteger(row.fixIndex)&&row.fixIndex>=0);
  const target=ltmExamples[row.fixIndex];
  assert.equal(target.status,'ACCEPTED');
  assert.equal(target.fixIndex,null);
  assert.equal(target.code,null);
  assert.equal(target.sha256,repairs.find(r=>r.original===row.sha256).corrected);
  fixes.add(target);
 }
 assert.deepEqual(fixes,new Set(ltmExamples.filter(r=>r.status==='ACCEPTED')));
 assert.equal(ltmExamples[2].fixIndex,ltmExamples[4].fixIndex);
});
