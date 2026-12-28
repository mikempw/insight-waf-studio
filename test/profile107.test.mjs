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
