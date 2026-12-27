import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {validateRecoveryDecision} from '../lib/rc91-studio-policy.mjs';
import {recoveryCode,verifyRehearsal} from './rc94-live.mjs';
import {recoveryProgram} from './rc49-service.mjs';
import {isInspection} from './rc57-authority.mjs';

const hash=n=>n.toString(16).padStart(64,'0');
const binding={inventory:hash(500),journalDigest:hash(501),pair:[[hash(1),hash(11)],[hash(2),hash(12)]]};
const decision={schema:1,action:'REBASE_SANDBOX_ONLY',historicalRecoveryVerified:false,deploymentEnabled:false,
 service:'qa_origin/priority/5-15-5',code:recoveryCode(),issued:2000,expires:600000,binding,
 references:[1,2].map(n=>({name:'F5BIGIP'+n,modules:n===1?'asm,ltm':'apm,ltm',target:hash(n),
  running:hash(20+n),config:hash(30+n),point:hash(40+n),boot:hash(50+n),restoreBoot:hash(60+n),
  initialBoot:hash(70+n),saved:hash(80+n),initialSaved:hash(80+n),restoreSaved:hash(80+n),licensedRestore:true}))};

test('sandbox rebaseline requires both exact targets and distinct verified guest boots',()=>{
 assert.equal(isInspection('recover94'),false);
 const verify=(d,at=3000)=>validateRecoveryDecision(d,binding,at);
 assert.deepEqual(verify(decision),decision);
 for(const at of [1999,600000])assert.throws(()=>verify(decision,at));
 for(const patch of [{historicalRecoveryVerified:true},{deploymentEnabled:true},{code:'bad'},
   {binding:{}},{action:'release'},{service:'other'},{expires:1900000}])
  assert.throws(()=>verify({...decision,...patch}));
 for(const patch of [{restoreSaved:hash(4)},{restoreBoot:hash(51)},{licensedRestore:false},{point:hash(42)},
   {target:hash(2)},{name:'other'},{modules:'apm,ltm'}]){
  const d=structuredClone(decision);
  Object.assign(d.references[0],patch);
  assert.throws(()=>verify(d));
 }
});

test('the committed exercise checks its exact original running hash before setup',()=>{
 for(const r of decision.references){
  const script=recoveryProgram(r.modules,r.running);
  assert.ok(script.includes(r.running)&&script.indexOf(r.running)<script.indexOf('batch "${create[@]}" &&'));
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 }
 assert.throws(()=>recoveryProgram('other',hash(1)));
 assert.throws(()=>recoveryProgram('asm,ltm',';true'));
});

test('a partial service observation cannot establish recovery',()=>{
 const a=['AAAAAAAA','AAAAAAAA'],b=['BBBBBBBB','BBBBBBBB'];
 const r={result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',outcome:'REHEARSED',origins:['AB'],
  restored:true,productionApproved:false,deploymentEnabled:false,historicalRecoveryVerified:false,
  managementRestored:true,licensedRestore:true,rollbackVerified:true,serviceRecoveryVerified:true,
  validationOnly:false,started:1,finished:3000,samples:{BEFORE:a,CHANGED:b,REVERTED:a}};
 assert.equal(verifyRehearsal(r,0),r);
 assert.throws(()=>verifyRehearsal(r,1));
 for(const field of Object.keys(r).filter(k=>typeof r[k]==='boolean'))
  assert.throws(()=>verifyRehearsal({...r,[field]:!r[field]},0));
 for(const values of [b,['AAAAAAAA'],['????????','AAAAAAAA']])
  assert.throws(()=>verifyRehearsal({...r,samples:{...r.samples,REVERTED:values}},0));
});
