import assert from 'node:assert/strict';
import test from 'node:test';
import data from '../public/qualification-data.mjs';
import {serviceAdvice} from '../public/rc88-review.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';
import {cases86} from './rc86-cases.mjs';

const originals=data.rows.filter(r=>r.reviewAction==='alternative');
const linked=r=>data.rows.find(t=>t.sources.some(s=>s[1]===r.correction.reference));

test('all service hints reflect the actual corrected declaration, logging and intended enforcement',async()=>{
 const {trials}=await serviceCriteria();
 const inputs=cases86();
 assert.equal(originals.length,47);
 const matched=new Set();
 for(const row of originals){
  const target=linked(row);
  const advice=serviceAdvice(row,target);
  const {before,after}=row.correction;
  const trial=trials.find(t=>inputs[t.originalIndex].text.replace(before,after)===inputs[t.alternativeIndex].text&&
   inputs[t.originalIndex].text.includes(before)&&inputs[t.alternativeIndex].text.includes(after)&&
   (t.field!=='state'||!t.corrected.name.endsWith('qa_guard')||
    row.sources[0][2]==='asm/inactive/'+[t.corrected.blocking,t.corrected.builder,t.listener.protocol.toLowerCase(),t.corrected.logging?'log':'quiet'].join('/')));
  assert.ok(trial);
  matched.add(trial.originalIndex);
  assert.equal(typeof advice,'string');
  if(trial.field==='min-active-members'){
   assert.match(advice,trial.corrected.priorities.length?/priorities 10 and 5/:/No explicit priority groups/);
  }else if(trial.field.startsWith('rate-limit-')){
   assert.match(advice,trial.additionalControl?/cannot prove separate destination limits/:/two source addresses/);
  }else if(trial.task==='asm/Policy attachment'){
   if(trial.corrected.blocking==='read back')assert.match(advice,/effective blocking mode/);
   else{
    assert.match(advice,trial.corrected.blocking==='disabled'?/Detection only/:/Blocking is enabled/);
    assert.ok(advice.includes('Policy Builder stays '+trial.corrected.builder+'.'));
    assert.ok(advice.includes('Test over '+trial.listener.protocol+' '));
    assert.match(advice,trial.corrected.logging?/check the illegal-request log/:/No illegal-request log profile/);
   }
  }else assert.match(advice,/5-second interval and a 16-second timeout/);
 }
 assert.equal(matched.size,47);
});

test('same-size substitutions, duplicates and reordered recovery actions never qualify for display',()=>{
 for(const row of originals){
  const target=linked(row);
  const {undo}=row.correction;
  const lines=undo.trimEnd().split('\n');
  for(const bad of [undo.replace('/Common/qa_service','/Common/existing'),
   lines.toReversed().join('\n')+'\n',lines.with(0,lines[1]).join('\n')+'\n',undo.trimEnd()]){
   assert.equal(serviceAdvice({...row,correction:{...row.correction,undo:bad}},target),null);
  }
  for(const patch of [{before:'unrelated'},{after:'unrelated'},{reference:'unrelated'}])
   assert.equal(serviceAdvice({...row,correction:{...row.correction,...patch}},target),null);
  for(const patch of [{modules:'ltm'},{build:'0.0.24'},{status:'INCONCLUSIVE'},{rollback:0}]){
   assert.equal(serviceAdvice(row,{...target,...patch}),null);
  }
 }
});
