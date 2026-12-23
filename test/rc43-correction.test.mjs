import test from 'node:test';
import assert from 'node:assert/strict';
import {corrections} from './rc43-correction.mjs';

test('rejected observations resolve to reviewed replacements or explicit lifecycle evidence',async()=>{
 const all=await corrections();
 assert.equal(all.size,339);
 assert.equal(all.get('ve-enabled #19').alternatives[0].reference,'rc41-link #0');
 assert.match(all.get('ve-enabled #19').alternatives[0].text,/router-addresses/);
 assert.equal(all.get('ve-verdicts #25').alternatives[0].mode,'DISCARDED');
 assert.equal(all.get('ve-enabled #27').alternatives[0].mode,'LIVE_ONLY');
 let templates=0,pairs=0;
 for(const row of all.values()){
  if(row.alternatives.length===2)pairs++;
  for(const item of row.alternatives){
   if(item.mode==='TEMPLATE'){
    templates++;
    assert.ok(item.text.includes('@EPHEMERAL@'));
   }
   if(['LIVE_ONLY','DISCARDED'].includes(item.mode))assert.equal(item.text,undefined);
  }
 }
 assert.equal(templates,7);
 assert.equal(pairs,6);
});
