import test from 'node:test';
import assert from 'node:assert/strict';
import {originals,candidates,provisioningVectors,capacityScope} from './profile107.mjs';
import {capacityProgram} from './module106-survey.mjs';

test('the 1.07 capacity survey binds both exact original profiles and only validates reversible batches',()=>{
 assert.equal(capacityScope(),'e68083f8200c64e9c14861ab9248a5c0e784736258b1ad02d67699823c50501c');
 assert.throws(()=>provisioningVectors('ltm'));
 for(const modules of originals){
  const v='3'.repeat(64),ref={modules,boot:v,saved:v,running:v};
  const rows=provisioningVectors(modules),script=capacityProgram(ref);
  assert.throws(()=>capacityProgram({...ref,disposableCopy:true}));
  assert.throws(()=>capacityProgram(ref,[]));
  assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|\bcommit\w*\b|\b(?:load|save) sys config/);
  assert.equal(script.match(/^probe_pair /gm).length,10);
  for(const [id,forward,inverse] of rows){
   assert.ok(script.includes('probe_pair '+id+' '+forward.length+' '+[...forward,...inverse].map(s=>"'"+s+"'").join(' ')));
   const state=new Set(modules.split(','));
   for(const [commands,expected] of [[forward,candidates[id]],[inverse,modules]]){
    for(const cmd of commands){
     const [,name,level]=/^modify sys provision ([a-z]+) level (none|nominal)$/.exec(cmd);
     assert.notEqual(name,'ltm');
     assert.equal(state.has(name),level==='none');
     if(level==='none')state.delete(name);else state.add(name);
    }
    assert.equal([...state].sort().join(','),expected);
   }
  }
 }
});

import capacity from '../evidence/capacity-107.json' with {type:'json'};
import {reducedVectors,reducedScope,alternatives} from './profile107.mjs';
test('the paired appliance controls distinguish the three disk refusals from seven clean inverse checks',()=>{
 assert.equal(capacity.scope,capacityScope());
 assert.equal(capacity.managementRestored&&capacity.baselineMatched,true);
 assert.deepEqual(capacity.results.map(r=>r.modules),originals);
 for(const [i,row] of capacity.results.entries()){
  assert.equal(row.status,'DISCARDED');
  assert.equal(row.validationOnly,true);
  assert.equal(row.productionApproved,false);
  assert.deepEqual(row.checks,provisioningVectors(row.modules).map(([id])=>
   i&&candidates[id].split(',').includes('swg')?{id,forward:'REJECTED 01071008:3',combined:'SKIPPED'}:
    {id,forward:'CLEAN',combined:'CLEAN'}));
 }
});
test('reduced scope keeps each reverse command tied to its original level',()=>{
 assert.equal(reducedScope(),'f3e2be63bc74afca90585f24a1b20802864277f5e83f3409b584e932e848d3bd');
 for(const mods of originals)for(const [id,forward,inverse] of reducedVectors(mods)){
  const expected=alternatives[id].split(','),original=mods.split(',');
  assert.deepEqual(inverse,forward.toReversed().map(cmd=>{
   const [,name,level]=/^modify sys provision ([a-z]+) level (nominal|none)$/.exec(cmd);
   assert.equal(level==='nominal',expected.includes(name));
   assert.notEqual(original.includes(name),expected.includes(name));
   return 'modify sys provision '+name+' level '+(original.includes(name)?'nominal':'none');
  }));
 }
});
