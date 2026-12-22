import {test} from 'node:test';
import assert from 'node:assert/strict';
import data from '../public/qualification-data.mjs';
import {attachPlatform} from './rc47-evidence.mjs';

test('all platform follow-ups preserve original evidence and remain blocked',()=>{
 const rows=data.rows.filter(r=>r.platformExercise);
 assert.equal(rows.length,7);
 for(const row of rows){
  assert.equal(row.verdict,'REVIEW');
  assert.equal(row.rollback,0);
  assert.ok(row.nativeRecovery);
  assert.equal(row.version,'17.5.1.6');
  assert.equal(row.build,'0.0.25');
 }
 assert.deepEqual(rows.map(r=>r.platformExercise.outcome).sort(),
  ['matched','matched','matched','residue','residue','unchanged','unchanged']);
 assert.equal(rows.filter(r=>r.platformExercise.detail.includes('ModuleNotLicensed')).length,1);
 assert.throws(()=>attachPlatform(new Map()));
});
