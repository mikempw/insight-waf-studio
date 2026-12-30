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

import reduced from '../evidence/reduced-107.json' with {type:'json'};
import {combinedProgram} from './module106-provision.mjs';
import {combinedSurveyProgram,combinedVectors} from './module106-survey.mjs';
import {trialProfile} from './profile107.mjs';
import {extendedRow,extendedUndo} from '../lib/scoped-model106.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
test('only the paired reduced profile can be proposed on the disposable copies',()=>{
 assert.equal(reduced.scope,reducedScope());
 assert.equal(reduced.managementRestored&&reduced.baselineMatched,true);
 assert.deepEqual(reduced.results.map(r=>r.modules),originals);
 assert.equal(trialProfile,candidates.access);
 for(const [i,row] of reduced.results.entries()){
  assert.equal(row.status,'DISCARDED');
  assert.equal(row.validationOnly,true);
  assert.equal(row.productionApproved,false);
  assert.deepEqual(row.checks,reducedVectors(row.modules).map(([id])=>
   i&&alternatives[id].split(',').includes('swg')?{id,forward:'REJECTED 01071008:3',combined:'SKIPPED'}:
    {id,forward:'CLEAN',combined:'CLEAN'}));
  const v='4'.repeat(64);
  const ref={name:'F5BIGIP'+(i+1),modules:row.modules,boot:v,saved:v,running:v,config:v,point:v,target:v};
  assert.throws(()=>combinedProgram(ref));
  const clone={...ref,disposableCopy:true};
  const script=combinedProgram(clone);
  assert.doesNotMatch(script,/modify sys provision swg/);
  assert.throws(()=>combinedSurveyProgram(clone));
  const probe=combinedSurveyProgram({...clone,modules:trialProfile});
  assert.equal(probe.match(/^probe_pair /gm).length,4);
  assert.doesNotMatch(probe,/cgnat|lsn-pool|anti-fraud|pem policy/);
  assert.throws(()=>combinedSurveyProgram({...clone,modules:alternatives.noswg}));
  assert.doesNotMatch(probe,/submit cli transaction(?! validate-only)|\bcommit\w*\b/);
 }
});
test('only the two paired protection commands qualify and duplicates remain blocked',()=>{
 const controls=combinedVectors();
 assert.equal(controls.length,12);
 for(let i=0;i<controls.length;i+=2){
  const [id,[create],[remove]]=controls[i];
  assert.deepEqual(controls[i+1],[id+'-collision',[create,create],[remove,remove]]);
  const row=extendedRow(create);
  assert.ok(['protection','carrier'].includes(row?.family),id);
  assert.ok(extendedUndo(row,remove));
  if(row.family==='protection')assert.equal(requireExtendedQualification([row]),true);
  else assert.throws(()=>requireExtendedQualification([row]),/EXTENDED_UNQUALIFIED/);
  assert.throws(()=>requireExtendedQualification([row,row]),/EXTENDED_UNQUALIFIED/);
 }
});

import blocked from '../evidence/license-107.json' with {type:'json'};
import {hash} from '../lib/live-verify.mjs';
import {dnsProgram,dnsScope} from './module106-survey.mjs';
test('the unlicensed copy is a provisioning observation with no task verdicts',()=>{
 const [,forward,reverse]=reducedVectors(originals[0]).find(([id])=>id==='noswg');
 assert.equal(blocked.request.requested,alternatives.noswg);
 assert.equal(blocked.request.forward,hash(forward.join('\n')));
 assert.equal(blocked.request.inverse,hash(reverse.join('\n')));
 assert.equal(blocked.prompt,'ModuleNotLicensed::Active');
 assert.equal(blocked.verdict,'BLOCKED_BEFORE_VALIDATION');
 assert.equal(blocked.objectVerdicts,0);
 assert.equal(blocked.request.rollbackVerified,false);
 assert.equal(blocked.request.productionApproved,false);
 assert.ok(Object.values(blocked.restoration).every(v=>v===true));
});
test('the original DNS diagnostic requires empty namespaces and discarded transactions',()=>{
 assert.equal(dnsScope(),'664ca9d81dc72ef451119595189af588a8f599b361fe73c5be6d1308ce4a17ba');
 const h='2'.repeat(64);
 for(const modules of originals){
  const ref={modules,running:h,saved:h,boot:h};
  const script=dnsProgram(ref);
  assert.equal(script.match(/^probe_pair /gm).length,12);
  assert.match(script,/cache_inventory \|\| return 1/);
  assert.match(script,/ModuleNotLicensed::Active/);
  assert.match(script,/MODULE_NOT_LICENSED.*exit 95/);
  assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|\bcommit\w*\b|\b(?:save|load) sys config/);
  assert.throws(()=>dnsProgram(ref,[]));
  assert.throws(()=>dnsProgram({...ref,disposableCopy:true}));
 }
});

import {originalScope,originalProgram,originalVectors} from './module106-survey.mjs';
import {spawnSync} from 'node:child_process';
test('bind access and bot controls separately and guard original inputs',()=>{
 assert.equal(originalScope(),'70fbac5153409d4f4a259d6495a78d3f4aa8113282004a5f88a660a2dd38c1aa');
 assert.throws(()=>originalScope([]));
 for(const [i,modules] of originals.entries()){
  const h='a'.repeat(64),ref={modules,running:h,saved:h,boot:h};
  const script=originalProgram(ref);
  const rows=originalVectors(modules);
  assert.equal(rows.length,i?12:2);
  assert.equal(script.match(/^probe_pair /gm).length,rows.length);
  assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|\bcommit\w*\b|\b(?:save|load) sys config/);
  assert.ok(script.indexOf('proposal_inventory || exit 96')<script.indexOf('\nprobe_pair '));
  if(i){
   assert.match(script,/list apm log-setting/);
   assert.match(script,/default-log-setting/);
   assert.doesNotMatch(script,/bot-defense/);
  }else{
   assert.match(script,/list security bot-defense profile/);
   assert.doesNotMatch(script,/create apm/);
  }
  assert.throws(()=>originalProgram({...ref,disposableCopy:true}));
  assert.throws(()=>originalProgram(ref,[]));
  if(process.platform==='linux'){
   const syntax=spawnSync('bash',['-n'],{input:script,encoding:'utf8'});
   assert.equal(syntax.status,0,syntax.stderr);
  }
 }
});

import {originalSurveyReview} from '../public/survey-review106.mjs';
test('PEM guidance names the appliance license hold separately from prior syntax failures',()=>{
 const {outcome,remedy}=originalSurveyReview('pem','Enforcement policy');
 assert.match(outcome,/ModuleNotLicensed/);
 assert.match(remedy,/PEM entitlement/);
 for(const [mod,task] of [['fps','Protection profile'],['cgnat','LSN pool']]){
  assert.doesNotMatch(originalSurveyReview(mod,task).outcome,/ModuleNotLicensed/);
 }
});

import routingHold from '../evidence/routing-107-hold.json' with {type:'json'};
test('the three-module routing request persisted on the copy despite matching tracked files and general readiness',()=>{
 const r=routingHold;
 const [,forward,undo]=provisioningVectors(originals[0]).find(([id])=>id==='routing');
 assert.equal(r.slot,1);
 assert.equal(r.disposableCopy,true);
 assert.equal(r.request.requested,'gtm,lc,ltm');
 assert.equal(r.request.forward,hash(forward.join('\n')));
 assert.equal(r.request.inverse,hash(undo.join('\n')));
 assert.equal(r.request.validatedAndDiscarded,3);
 assert.deepEqual(r.ready,{config:true,license:true,provision:true});
 for(const state of [r.postRequest,r.postRestart])assert.equal(state,'ModuleNotLicensed::Active');
 for(const field of ['profilePersistedAcrossRestart','trackedFilesUnchanged','grantClosed','originalDiskRestored',
  'managementRestored','baselineMatched','temporaryCopyRemoved'])assert.equal(r[field],true);
 for(const value of [r.inverseCommitted,r.request.provisioningVerified,r.request.rollbackVerified,r.productionApproved,
  r.deploymentEnabled])assert.equal(value,false);
});
