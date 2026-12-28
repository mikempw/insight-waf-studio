import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixtureGroups,platforms,profiles,requiredBatches} from './scope106.mjs';
import {catalog,compileStep,contract} from '../public/change-wizard.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {pairedTransactions} from '../lib/plan-qualification.mjs';
import {pairedWizard} from '../lib/wizard-evidence.mjs';
import {change,hash,undo} from '../lib/live-verify.mjs';
import prior from '../evidence/wizard-controller.json' with {type:'json'};
import temporal from '../evidence/temporal-controller.json' with {type:'json'};

test('every modeled wizard form maps to exactly one attended example alongside the direct priority operation',()=>{
 const forms=catalog.flatMap(([module,,...tasks])=>tasks.map(task=>contract(module,task)));
 const names=forms.filter(f=>f.validation!=='intent only').map(f=>f.module+'/'+f.task);
 assert.equal(names.length,17);
 for(const form of forms.filter(f=>f.validation==='intent only'))assert.equal(compileStep(form),null);
 const rows=Object.values(fixtureGroups).flat().flatMap(compileProposal);
 assert.equal(rows.length,18);
 const wizard=rows.filter(r=>r.task!=='Priority');
 assert.deepEqual(wizard.map(r=>r.module+'/'+r.task).sort(),names.sort());
 for(const row of wizard)assert.equal(compileStep(row),row.command);
 assert.deepEqual(fixtureGroups.priority,[change]);
 assert.deepEqual(inverseLines(compileProposal(change),undo),[undo]);
 // The service steps intentionally reuse objects. Flattening them into
 // one change would invalidate the receipt and the reverse ordering.
 const [create,edit,attach]=fixtureGroups.service;
 assert.throws(()=>compileProposal(create+'\n'+edit),/REPEATED_OBJECT/);
 assert.throws(()=>compileProposal(edit+'\n'+attach),/REPEATED_OBJECT/);
 assert.deepEqual(compileProposal(fixtureGroups.interface[0]).map(r=>r.task),['Interface']);
});

test('fixed batches match the historical paired plan receipts including both priority proposals',()=>{
 assert.ok(pairedWizard(prior.wizard));
 assert.ok(pairedTransactions(prior.results));
 for(const [group,proposals] of Object.entries(fixtureGroups)){
  const recorded=group==='priority'?prior.results:prior.wizard[group];
  assert.deepEqual(recorded.map(r=>r.modules),profiles);
  for(const run of recorded){
   if(group==='priority')assert.equal(run.proposals[1],hash(change));
   else{
    assert.deepEqual(run.proposals,proposals.map(hash));
    assert.deepEqual(run.tasks,proposals.flatMap(compileProposal).map(r=>r.task));
   }
  }
 }
});

test('the 1.0 Temporal campaign accounts only for priority across six contexts',()=>{
 const batches=requiredBatches();
 assert.deepEqual(platforms,['win32','linux','docker']);
 assert.deepEqual(profiles,['asm,ltm','apm,ltm']);
 assert.equal(batches.length,42);
 assert.equal(new Set(batches.map(b=>[b.platform,b.modules,b.digest].join('/'))).size,42);
 const tasks=rows=>rows.flatMap(({group,index})=>compileProposal(fixtureGroups[group][index]));
 assert.equal(tasks(batches).length,108);
 assert.equal(temporal.scenario,'priority-5-15-5');
 const historical=temporal.runs.map(run=>{
  assert.equal(run.status,'OBSERVED');
  assert.equal(run.cleanup,true);
  assert.equal(run.baselineMatched,true);
  assert.equal(run.history.at(-1),'RESTORED');
  return {platform:run.platform,modules:run.modules,group:'priority',index:0,digest:hash(change)};
 });
 const missing=batches.filter(b=>!historical.some(r=>r.platform===b.platform&&r.modules===b.modules&&r.digest===b.digest));
 assert.equal(missing.length,36);
 assert.equal(tasks(missing).length,102);
 assert.ok(missing.every(b=>b.group!=='priority'));
});
