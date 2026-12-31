import test from 'node:test';
import assert from 'node:assert/strict';
import {reviews} from '../public/access-task-review.mjs';
import {taskComparison} from '../public/task-comparison.mjs';
import {originalScope,originalVectors} from './module106-survey.mjs';
import original from '../evidence/original-107.json' with {type:'json'};
import paired from '../evidence/extended-106-corrections.json' with {type:'json'};
import prior from './rc29-apm-controls.json' with {type:'json'};
import {accessRemedies} from './remedy107-access.mjs';
import remedies from '../evidence/remedy-107-controls.json' with {type:'json'};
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

test('APM comparisons distinguish the missing LDAP DN from the unresolved SWG configuration error',()=>{
 assert.equal(original.scope,originalScope());
 const report=original.results.find(r=>r.modules==='apm,ltm');
 assert.deepEqual([report.version,report.build,report.status,report.validationOnly,report.productionApproved],
  ['17.5.1.6','0.0.25','DISCARDED',true,false]);
 const vectors=originalVectors(report.modules);
 assert.deepEqual(report.checks.map(c=>c.id),vectors.map(v=>v[0]));
 for(const [entry,id,forward] of [
  [aaa,'ldap-address-only','REJECTED 01071175:3'],[aaa,'ldap-direct','REJECTED 01071175:3'],
  [gateway,'swg-profile-only','REJECTED 01071146:3'],[gateway,'swg-linked','REJECTED 01070734:3'],
  [request,'request-perflow','STAGE'],[request,'request-per-flow','STAGE']
 ]){
  assert.deepEqual(report.checks.find(c=>c.id===id),{id,forward,combined:'SKIPPED'});
  const result=entry.review(entry.example);
  if(forward==='STAGE')assert.match(result.warnings[0],/perflow and per-flow.*staging.*No MCPD verdict/);
  else assert.ok(result.warnings[0].includes(forward.slice(9)));
  assert.equal(result.deploymentEnabled||result.rollbackVerified||result.nativeVerified,false);
 }
 assert.deepEqual(prior.rows[0].codes,['01071175']);
 assert.match(aaa.review(aaa.example).warnings[1],/administrator distinguished name.*protected credential on the device.*out of this plan/);
 assert.match(vectors.find(v=>v[0]==='swg-linked')[1][1],/access-policy .*default-log-setting/);
 assert.match(gateway.review(gateway.example).warnings[1],/generic configuration error.*cause is unknown.*SWG provisioned.*redacted diagnostic/);
});

test('the original 1.07 survey separates LDAP merge validation from staging and skips every access inverse',()=>{
 // The later expanded survey has a different scope.
 assert.equal(remedies.scope,'4046b59731ef23901d3bb00608c7b78bd3b183e846027ef34ab9fc7f41b1197d');
 assert.equal(remedies.managementRestored&&remedies.baselineMatched,true);
 assert.deepEqual(remedies.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 const ids=accessRemedies().map(([id])=>id);
 assert.deepEqual(ids,['ldap-address','ldap-dn','request-control','request-flow-access','request-flow-policy','request-flow','request-access']);
 for(const r of remedies.results){
  assert.deepEqual([r.version,r.build,r.status,r.validationOnly,r.cleanup,r.productionApproved],
   ['17.5.1.6','0.0.25','DISCARDED',true,true,false]);
  const outcomes=r.modules==='apm,ltm'?
   ['REJECTED 01071175:3','REJECTED 01071176:3',...Array(5).fill('STAGE_SYNTAX_INVALID')]:
   Array(7).fill('STAGE_SYNTAX_UNEXPECTED');
  assert.deepEqual(r.checks.filter(c=>/^(ldap|request)-/.test(c.id)),[
   ...ids.map((id,i)=>({id,forward:outcomes[i],combined:'SKIPPED'})),
   {id:'ldap-merge',merge:'REJECTED 01071176:3'},{id:'ldap-bind-merge',merge:'ACCEPTED'}
  ]);
 }
 for(const task of [aaa,request]){
  const result=task.review(task.example);
  assert.equal(result.status,'REVIEW');
  assert.equal(result.rollbackVerified||result.productionApproved||result.deploymentEnabled,false);
  assert.doesNotMatch(result.warnings.join(' '),/admin-dn|cn=reader|@EPHEMERAL@|admin-encrypted-password/);
 }
});

test('Compare settings displays the recorded APM findings separately from the proposed change',()=>{
 for(const [entry,expected] of [[aaa,/01071175:3.*administrator distinguished name.*01071176:3.*Both VEs rejected the DN-only merge.*temporary bind value for merge validation only.*No login, committed change or rollback/],
  [gateway,/01070734:3.*cause is unknown/],[request,/perflow and per-flow.*No MCPD verdict.*four additional spellings.*invalid syntax.*unexpected syntax/]]){
  const labels=[];
  let compare;
  function el(tag,label){
   if(label)labels.push(label);
   const node={setAttribute(){},append(){},replaceChildren(){}};
   if(tag==='button'&&label==='Compare settings')compare=node;
   return node;
  }
  taskComparison({module:entry.module,task:entry.task,el,content:el('div'),drafts:new Map()});
  compare.onclick();
  const text=labels.join(' ');
  assert.match(text,/Review required.*Proposed changes.*Warnings/);
  assert.match(text,expected);
  assert.match(text,/MCPD acceptance and rollback remain unverified/);
  assert.doesNotMatch(text,/Add to change plan/);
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
 blocked(aaa,p=>p.signals.bindConfigured=false,/administrator DN.*protected bind credential on the device/);
 blocked(aaa,p=>p.signals.backupLoginAvailable=false,/recovery login/);
 assert.doesNotMatch(change(aaa,p=>p.signals.bindConfigured=false).blockers.join(' '),/recovery login/);
 assert.doesNotMatch(change(aaa,p=>p.signals.backupLoginAvailable=false).blockers.join(' '),/bind credential/);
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

import interrupted from '../evidence/protection-107-interrupted.json' with {type:'json'};
test('a restored URL filter cannot establish a rollback for the interrupted bot profile',()=>{
 assert.deepEqual(interrupted.attempts.map(r=>r.history.at(-1)),['RESTORED','DISPATCHING']);
 assert.equal(interrupted.status,'UNCONFIRMED');
 assert.equal(interrupted.productionApproved,false);
 assert.equal(interrupted.remainingDigestMatched,false);
 assert.equal(interrupted.restoration.savedMatched,true);
 assert.equal(interrupted.restoration.runningMatched,false);
 assert.equal(interrupted.restoration.temporaryStorageRemoved,true);
});

import {protectionRow} from '../lib/protection107.mjs';
import {requireProtectionQualification} from '../lib/protection-qualification107.mjs';
test('bot review distinguishes restored detached creation from listener-bound edits',()=>{
 const command='create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled';
 const row=protectionRow(command);
 assert.equal(requireProtectionQualification([row]),true);
 assert.throws(()=>requireProtectionQualification([{...row,value:'enabled'}]),/PROTECTION_UNQUALIFIED/);
 const report=bot.review(bot.example);
 assert.match(report.warnings.join(' '),/Both test VEs restored a detached profile with strict API mitigation disabled/);
 assert.match(report.warnings.join(' '),/Rollback for a listener-bound change remains unverified/);
 assert.equal(report.status,'REVIEW');
 assert.equal(report.deploymentEnabled,false);
});

test('both per-request merge surveys distinguish a missing agent from a policy type without enabling delivery',async()=>{
 const {requestScope,requestCases}=await import('./request107.mjs');
 const {default:record}=await import('../evidence/request-107-merge.json',{with:{type:'json'}});
 const {trials}=record;
 assert.deepEqual(trials.map(t=>t.slot),[1,2]);
 assert.equal(trials[0].source,trials[1].source);
 assert.equal(trials[0].trial,trials[1].trial);
 assert.notEqual(trials[0].grant,trials[1].grant);
 let previous=0;
 for(const t of trials){
  assert.equal(t.guards.length,6);
  for(const at of [t.started,...t.guards,t.finished]){
   assert.ok(Number.isSafeInteger(at)&&at>previous);
   previous=at;
  }
  for(const flag of ['grantClosed','managementRestored','baselineMatched'])assert.equal(t[flag],true);
  assert.deepEqual(t.result,{result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',
   modules:['asm,ltm','apm,ltm'][t.slot-1],scope:requestScope(String(t.slot)),validationOnly:true,
   productionApproved:false,deploymentEnabled:false,rollbackVerified:false,trafficVerified:false,cleanup:true,
   checks:requestCases().map(([id],i)=>({id,merge:['ACCEPTED','INCONCLUSIVE','REJECTED 01020036:3','ACCEPTED'][i]}))});
 }
 const review=request.review(request.example);
 assert.equal(review.deploymentEnabled||review.rollbackVerified,false);
 assert.match(review.warnings.join(' '),/per-rq-policy.*ending-reject.*01020036:3.*only path leads to Reject.*Leave the example unattached/);
});
