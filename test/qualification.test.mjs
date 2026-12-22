import assert from 'node:assert/strict';
import test from 'node:test';
import {snapshot} from './qualification.mjs';
import data from '../public/qualification-data.mjs';

test('published qualification matches current pinned corpus and worker',async()=>{
 assert.deepEqual(data,await snapshot());
 assert.equal(data.rows.length,1403);
 assert.equal(data.rows.flatMap(r=>r.sources).length,1503);
 const review=data.rows.filter(r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW');
 assert.equal(review.length,435);
 assert.equal(review.filter(r=>r.structural===true).length,424);
 assert.equal(review.filter(r=>r.structural===false).length,11);
 const platform=review.filter(r=>r.structural===false&&!r.sources.every(s=>s[0]==='VCMP'));
 assert.equal(platform.length,10);
 assert.equal(platform.filter(r=>r.guidance.some(g=>g.includes('Same build and provisioning.'))).length,7);
 assert.equal(platform.filter(r=>r.guidance.some(g=>g.includes('Different provisioning.'))).length,3);
 const partial=review.filter(row=>row.findings.includes('STRICT_COVERAGE'));
 assert.equal(partial.length,14);
 assert.ok(partial.every(row=>row.guidance.some(g=>g.includes('asm policy /')&&g.includes('recovery copy'))));
 for(const row of review){
  assert.ok(row.guidance.length&&row.guidance.every(Boolean));
  assert.equal(row.rollback,0);
 }
 for(const row of data.rows){
  if(row.verdict==='PASS'){
   assert.equal(row.status,'ACCEPTED');
   assert.equal(row.rollback,1);
  }
  if(row.status.endsWith('REJECTED'))assert.ok(row.sources.every(s=>s[4]&&s[5]));
 }
});
