import test from 'node:test';
import assert from 'node:assert/strict';
import {reviews} from '../public/access-task-review.mjs';
import paired from '../evidence/extended-106-corrections.json' with {type:'json'};
import prior from './rc29-apm-controls.json' with {type:'json'};
import topics from './rc30-topics.json' with {type:'json'};

const [aaa,request,gateway,bot]=reviews;
function change(task,edit){
 const input=structuredClone(task.example);
 edit(input);
 return task.review(input);
}
function blocked(task,edit,pattern){
 const report=change(task,edit);
 assert.equal(report.status,'BLOCK');
 assert.match(report.blockers.join(' '),pattern);
 assert.equal(report.deploymentEnabled,false);
}

test('recorded staging failures remain distinct from the two profile-specific MCPD rejections',()=>{
 assert.equal(prior.mode,'verify-merge');
 assert.equal(prior.rows[10].status,'ACCEPTED');
 assert.equal(prior.rows[10].templateSha256,'b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90');
 assert.deepEqual(topics.topics['security bot-defense profile']['api-access-strict-mitigation'],['enabled','disabled']);
 assert.deepEqual(paired.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const [entry,outcomes] of [[aaa,['STAGE','STAGE']],[request,['STAGE','STAGE']],
  [gateway,['STAGE','REJECTED 01071146:3']],[bot,['REJECTED 01020036:3','STAGE']]]){
  const report=entry.review(entry.example);
  const results=paired.results.map(r=>r.checks.find(c=>c.id===report.recordedFixture));
  assert.deepEqual(results.map(r=>r.forward),outcomes);
  assert.ok(results.every(r=>r.combined==='SKIPPED'));
  assert.match(report.warnings[0],/staging/);
  for(const result of outcomes)if(result.startsWith('REJECTED'))assert.ok(report.warnings[0].includes(result.slice(9)));
 }
});

test('a comparison describes the edit and its original value without generating commands or authorization',()=>{
 assert.deepEqual(reviews.map(r=>r.module+'/'+r.task),
  ['apm/AAA server','apm/Per-request policy','swg/Access profile','security/Bot defense']);
 for(const entry of reviews){
  const snapshot=structuredClone(entry.example);
  const report=entry.review(entry.example);
  assert.deepEqual(entry.example,snapshot);
  assert.equal(report.status,'REVIEW');
  assert.deepEqual(report.blockers,[]);
  assert.equal(report.changes.length,1);
  assert.equal(report.restore.length,2);
  assert.equal(report.command,undefined);
  const field=Object.keys(snapshot.before).find(k=>snapshot.before[k]!==snapshot.after[k]);
  assert.ok(report.restore[0].includes(field+' to '+snapshot.before[field]));
  for(const key of ['nativeVerified','rollbackVerified','productionApproved','deploymentEnabled'])assert.equal(report[key],false);
  assert.deepEqual(JSON.parse(JSON.stringify(report)),report);
  blocked(entry,p=>p.after=p.before,/match the original/);
  blocked(entry,p=>p.restore.originalAvailable=false,/original configuration/);
  blocked(entry,p=>p.restore.dependenciesPreserved=false,/referenced objects/);
  blocked(entry,p=>p.provisioned=[],/provisioning/);
  blocked(entry,p=>{for(const k of Object.keys(p.inventory))p.inventory[k]=[]},/Original configuration.*Proposed configuration/);
 }
});

test('unknown fields, credential containers, URLs and ambiguous dependency lists fail without reflecting values',()=>{
 for(const entry of reviews){
  for(const location of [null,'signals','inventory','before','after','restore']){
   for(const key of ['password','admin-dn','privateKey','token','command','__proto__']){
    const input=structuredClone(entry.example);
    Object.defineProperty(location?input[location]:input,key,{value:'sample-sensitive-data',enumerable:true});
    assert.throws(()=>entry.review(input),error=>!error.message.includes('sample-sensitive-data'));
   }
  }
  for(const value of ['user:secret@example.invalid','/Common/../name','/Common/a b','/Common/x\ncommand',{},null])
   assert.throws(()=>change(entry,p=>p.object=value));
  assert.throws(()=>change(entry,p=>p.signals[Object.keys(p.signals)[0]]='true'));
  assert.throws(()=>change(entry,p=>Object.values(p.inventory)[0].push('/Common/Duplicate','/Common/duplicate')));
  assert.throws(()=>change(entry,p=>p.provisioned.push('unknown')));
 }
});

test('AAA requires an isolated, protected directory and an independent recovery login',()=>{
 for(const address of ['ldap://user:password@host','192.0.2.23/24','127.0.0.1','0.0.0.0','192.0.2.256','224.0.0.1'])
  assert.throws(()=>change(aaa,p=>p.after.address=address));
 for(const port of ['636',0,65536,636.5])assert.throws(()=>change(aaa,p=>p.before.port=port));
 blocked(aaa,p=>p.after.transport='unencrypted',/protected directory/);
 blocked(aaa,p=>p.signals.bindConfigured=false,/bind/);
 blocked(aaa,p=>p.signals.backupLoginAvailable=false,/recovery login/);
 blocked(aaa,p=>p.signals.trustVerified=false,/trusted server identity/);
});

test('per-request failure branches and both versions of the subroutine must be reviewed',()=>{
 for(const key of ['fallback','timeout'])blocked(request,p=>p.after[key]='allow',/denial on failure/);
 blocked(request,p=>p.inventory.subroutines.shift(),/Original configuration requires/);
 blocked(request,p=>p.inventory.subroutines.pop(),/Proposed configuration requires/);
 blocked(request,p=>p.signals.sessionPolicyPresent=false,/parent session/);
 blocked(request,p=>p.signals.denyBranchTested=false,/denied request/);
});

test('SWG and bot-defense reviews refuse absent dependencies and unsupported provisioning combinations',()=>{
 blocked(gateway,p=>p.provisioned.push('urldb'),/01071ad3/);
 blocked(gateway,p=>p.signals.licensed=false,/licensing/);
 blocked(gateway,p=>p.signals.authenticationTested=false,/authentication/);
 blocked(gateway,p=>p.inventory.filters.pop(),/Proposed configuration requires/);
 blocked(bot,p=>p.after.parent=p.object,/inherit from itself/);
 blocked(bot,p=>p.after.parent='/Common/bot-defense-balanced',/Proposed configuration requires/);
 blocked(bot,p=>p.signals.apiClientsTested=false,/API clients/);
 blocked(bot,p=>p.signals.browserClientsTested=false,/browser requests/);
 assert.throws(()=>change(bot,p=>p.after.strictApiMitigation='enabled'));
});
