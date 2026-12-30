import test from 'node:test';
import assert from 'node:assert/strict';
import {assessProvisioning107,provisioningSources} from './provisioning107.mjs';
import {originals,candidates,alternatives} from './profile107.mjs';
import {provisionProgram,combinedProgram} from './module106-provision.mjs';

const files=provisioningSources();
const report=assessProvisioning107(files);

test('row 43 identifies paired copy profiles without counting object recovery as a provisioning reversal',()=>{
 assert.equal(report.row,43);
 assert.equal(report.status,'HOLD');
 assert.deepEqual(report.profiles.map(p=>p.slots.map(s=>[s.slot,s.modules,s.objectTrials])),[
  [[1,'afm,asm,avr,gtm,ltm',9],[2,'afm,asm,avr,gtm,ltm',9]],
  [[1,'apm,asm,ltm',7],[2,'apm,asm,ltm',7]],
  [[1,'asm,ltm',2],[2,'apm,ltm',2]],
  [[1,'cgnat,ltm',2],[2,'cgnat,ltm',2]]
 ]);
 assert.deepEqual(report.surveyedModuleCoverage,{
  observedOnBoth:['afm','apm','asm','avr','cgnat','gtm','ltm'],
  missingPairedObservation:['dos','fps','lc','pem','sslo','swg']
 });
 assert.deepEqual(report.carrier.map(r=>[r.status,r.active,r.levelsRecovered,r.runningMatched,r.savedMatched]),[
  ['RESTORE_DRIFT',true,true,false,false],['RESTORE_DRIFT',true,true,false,true]]);
 for(const r of report.originalReturn106){
  assert.ok(r.originalBooted&&r.ready&&r.configurationLoaded&&r.savedMatched);
  assert.equal(r.runningMatched,false);
 }
 for(const flag of ['provisioningVerified','rollbackVerified','productionApproved','deploymentEnabled'])
  assert.equal(report[flag],false);
 assert.doesNotMatch(JSON.stringify(report),/grant|password|privateKey|ssh|credential/i);
});

test('forward plus inverse validation cannot establish startup or entitlement on another slot',()=>{
 const [first,second]=report.discarded;
 assert.deepEqual(first,{slot:1,modules:'asm,ltm',accepted:17,rejected:[]});
 assert.equal(second.accepted,12);
 assert.deepEqual(second.rejected,[...Object.values(candidates),...Object.values(alternatives)]
  .filter(m=>m.split(',').includes('swg')).map(modules=>({modules,result:'REJECTED 01071008:3'})));
 assert.deepEqual(report.startupFailure,{
  slot:1,requested:'apm,asm,cgnat,fps,ltm,pem',feature:'pem',code:'01010044:5',
  verdict:'BLOCKED_BEFORE_VALIDATION',originalDiskRestored:true
 });
});

test('legacy module and combined profile tools only submit forward, even when they validate all three controls',()=>{
 const hash='c'.repeat(64);
 for(const [index,modules] of originals.entries()){
  const ref={name:'F5BIGIP'+(index+1),modules,target:hash,running:hash,saved:hash,boot:hash,config:hash,point:hash,disposableCopy:true};
  for(const program of [provisionProgram,combinedProgram]){
   const script=program(ref);
   assert.match(script,/discard "\$\{forward\[@\]\}"\s*\|\| exit 82/);
   assert.match(script,/discard "\$\{inverse\[@\]\}"\s*\|\| exit 83/);
   assert.match(script,/discard "\$\{forward\[@\]\}" "\$\{inverse\[@\]\}"\s*\|\| exit 84/);
   assert.equal(script.match(/commit_copy "/g)?.length,1);
   assert.match(script,/commit_copy "\$\{forward\[@\]\}"[^\n]+\necho REQUESTED\s*$/);
  }
 }
});

test('the report holds on missing, edited or swapped receipts and accepts CRLF checkouts',()=>{
 const crlf=Object.fromEntries(Object.entries(files).map(([k,v])=>[k,v.replace(/\r?\n/g,'\r\n')]));
 assert.deepEqual(assessProvisioning107(crlf),report);
 for(const name of Object.keys(files)){
  const copy={...files};
  delete copy[name];
  assert.throws(()=>assessProvisioning107(copy),/PROVISIONING_107_EVIDENCE/);
  assert.throws(()=>assessProvisioning107({...files,[name]:files[name]+' '}),/PROVISIONING_107_EVIDENCE/);
 }
 for(const [key,mutate] of [
  ['carrier-107-live',r=>r.trials.pop()],
  ['carrier-107-provision',r=>r.trials[1].report.rollbackVerified=true],
  ['module-106-live',r=>r.trials[0].slot=2],
  ['file-107-live',r=>r.trials.pop()],
  ['ui-107-live',r=>r.trials[0].baselineMatched=false],
  ['license-107',r=>r.request.rollbackVerified=true],
  ['module-106-restore',r=>r.copies[1].runningMatched=true],
  ['reduced-107',r=>r.results.reverse()],
  ['capacity-107',r=>r.results[1].checks[0].forward='CLEAN']
 ]){
  const sample=JSON.parse(files[key]);
  mutate(sample);
  assert.throws(()=>assessProvisioning107({...files,[key]:JSON.stringify(sample,null,2)+'\n'}),/PROVISIONING_107_EVIDENCE/);
 }
});
