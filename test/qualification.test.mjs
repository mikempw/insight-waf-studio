import assert from 'node:assert/strict';
import test from 'node:test';
import {snapshot} from './qualification.mjs';
import data from '../public/qualification-data.mjs';

test('published qualification matches current pinned corpus and worker',async()=>{
 assert.deepEqual(data,await snapshot());
 assert.equal(data.rows.length,1411);
 assert.equal(data.rows.flatMap(r=>r.sources).length,1511);
 const checked=data.rows.filter(r=>r.checkpoint);
 assert.equal(checked.length,1066);
 assert.equal(checked.reduce((n,r)=>n+r.checkpoint.prefixes,0),5041);
 assert.equal(checked.filter(r=>r.checkpoint.updated===1).length,7);
 for(const r of data.rows){
  assert.equal(!!r.checkpoint,r.status==='ACCEPTED'&&!r.sources.every(s=>s[0]==='VCMP'));
 }
 const held=checked.filter(r=>r.verdict==='REVIEW');
 assert.equal(held.length,442);
 assert.equal(held.reduce((n,r)=>n+r.checkpoint.prefixes,0),2337);
 assert.ok(held.every(r=>r.rollback===0));
 const rejected=data.rows.filter(r=>r.status.endsWith('REJECTED'));
 assert.equal(rejected.length,337);
 for(const row of rejected){
  assert.ok(row.remedies?.length);
  for(const fix of row.remedies){
   if(fix.kind!=='ACCEPTED'){
    assert.ok(['DISCARDED','LIVE_ONLY'].includes(fix.kind));
    assert.equal(fix.target,undefined);
    continue;
   }
   assert.equal(fix.sameContext,true);
   const target=data.rows.find(r=>r.sources.some(s=>s[1]===fix.target));
   assert.equal(target.status,'ACCEPTED');
   assert.equal(target.modules,row.modules);
   assert.equal(target.version,row.version);
   assert.equal(target.build,row.build);
   assert.equal(fix.rollback,target.rollback===1);
  }
 }
 const review=data.rows.filter(r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW');
 assert.equal(review.length,443);
 assert.equal(review.filter(r=>r.structural===true).length,432);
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
