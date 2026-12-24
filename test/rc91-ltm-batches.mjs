// Fixed projections of the 29 LTM-only recovery reviews. No customer input.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {cases86} from './rc86-cases.mjs';
import {generateServiceFix} from '../public/rc88-service-fixes.mjs';
import {teardown} from './qualification-recovery.mjs';
const digest=a=>createHash('sha256').update(JSON.stringify(a)).digest('hex');
export function ltmBatches(){
 assert.equal(arguments.length,0);
 const cases=cases86().slice(0,34);
 const rows=cases.filter(r=>![0,3,5,14,24].includes(r.index)).map(({text,index,sha256})=>{
  const forward=text.trimEnd().split('\n').map(line=>{
   const [,head,fields]=/^(ltm (?:node|virtual|pool|monitor https) \/Common\/qa_[a-z]+) \{ (.*) \}$/.exec(line);
   // The two nodes were already created with their addresses. The pool
   // references them by name. No duplicate member address is needed.
   const body=fields.replace(/ (members|profiles) \{/g,' $1 add {')
    .replace(/^(members|profiles) \{/,'$1 add {')
    .replace(' persist {',' persist replace-all-with {')
    .replace(/(qa_[ab]:8443) \{ address 192\.0\.2\.8[12] \}/g,'$1')
    .replace(/(priority-group (?:5|10)) address 192\.0\.2\.8[12]/g,'$1')
    .replace(/(\/Common\/(?:http|tcp)) \{ \}/g,'$1 { context all }');
   return 'create '+head+' '+body;
  });
  const undo=teardown(text).split('\n');
  assert.deepEqual(undo.slice().sort(),forward.map(c=>'delete '+c.slice(7).split(/(?<=qa_[a-z]+) /)[0]).sort());
  assert.ok([...forward,...undo].every(c=>/^(create|delete) ltm [a-zA-Z0-9._:/{} -]{1,700}$/.test(c)));
  return {index,sha256,forward,undo};
 });
 assert.equal(rows.length,29);
 assert.equal(digest(rows),'b1bb7780aa636b3d0af8c4ebbaf22640246b9ea552507f5e648cf7602788b2c1');
 return {rows,suite:digest(rows)};
}

// Several archived warnings yield the same alternative. Rehearse each
// distinct alternative once per profile and retain every source mapping.
export function correctedBatches(){
 assert.equal(arguments.length,0);
 const alternatives=new Map(),links=[];
 for(const {index,forward,undo} of ltmBatches().rows){
  const fix=generateServiceFix(index);
  const original=forward.join('\n');
  assert.equal(original.split(fix.before).length,2);
  const commands=original.replace(fix.before,fix.after).split('\n');
  const sha256=createHash('sha256').update(fix.corrected).digest('hex');
  const prior=alternatives.get(sha256);
  if(prior){
   assert.deepEqual(prior.undo,undo);
   assert.deepEqual(prior.forward,commands);
  }else alternatives.set(sha256,{index,sha256,forward:commands,undo});
  links.push([index,alternatives.get(sha256).index]);
 }
 const rows=[...alternatives.values()],suite=digest(rows);
 assert.equal(suite,'0404bd75f6fe2a6fb80e5a38a0b79388232505ff764102c8eaa83a532c0dec5f');
 return {rows,suite,links};
}
