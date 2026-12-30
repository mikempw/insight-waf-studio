import assert from 'node:assert/strict';
import test from 'node:test';
import detail from '../evidence/stage-107-controls.json' with {type:'json'};
import stages from '../evidence/stage-106-controls.json' with {type:'json'};
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import access from './rc88-access-live.json' with {type:'json'};
import visibility from './rc91-ve-provision-check.json' with {type:'json'};
import {examples as a} from '../public/operation-examples-a.mjs';
import {examples as b} from '../public/operation-examples-b.mjs';
import {extendedOperation,extendedQualified} from '../public/extended-operations.mjs';
import {surveyReview,originalSurveyReview,moduleGuidance,moduleRequirement} from '../public/survey-review106.mjs';

function captured(report,id){
 return report.results.map(row=>{
  assert.equal(row.validationOnly,true);
  assert.equal(row.status,'DISCARDED');
  const {forward,combined}=row.checks.find(c=>c.id===id);
  return [row.modules,forward,combined];
 });
}
const clean=['CLEAN','CLEAN'],stage=['STAGE','SKIPPED'];
function verify(report,id,asm,apm=asm){
 assert.deepEqual(captured(report,id),[['asm,ltm',...asm],['apm,ltm',...apm]]);
}
// The old receipt is still checked after promotion to a different profile.
const outcome=(m,t)=>originalSurveyReview(m,t).outcome;
test('only the eight separate module forms show the five-module guidance',()=>{
 const covered=[...a,...b].filter(({module:m,task:t})=>moduleGuidance(m,t));
 assert.equal(covered.length,8);
 assert.match(moduleRequirement,/Standalone.*17\.5\.1\.6 build 0\.0\.25.*AFM, ASM, AVR, GTM and LTM.*nominal/);
 for(const {module:m,task:t} of covered){
  assert.equal(extendedQualified(m,t),true);
  assert.equal(surveyReview(m,t),null);
  assert.ok(originalSurveyReview(m,t));
  assert.match(moduleGuidance(m,t),/^[A-Z].{30,230}\.$/);
 }
 assert.equal(moduleGuidance('sys','Logging'),null);
 assert.equal(moduleGuidance('gtm','DNS listener'),null);
});

test('all remaining typed examples have bounded offline guidance and no authorization fields',()=>{
 const rows=[...a,...b];
 assert.equal(rows.length,36);
 for(const {module:m,task:t} of rows){
  assert.ok(extendedOperation(m,t));
  const info=surveyReview(m,t);
  if(extendedQualified(m,t)){assert.equal(info,null);continue}
  assert.ok(info,m+'/'+t);
  assert.ok(Object.isFrozen(info));
  assert.deepEqual(Object.keys(info),['outcome','remedy']);
  for(const sentence of [info.outcome,info.remedy]){
   assert.match(sentence,/^[A-Z].{32,280}\.$/);
   assert.doesNotMatch(sentence,/[<>\r\n;]|production ready|approved|deployment enabled|rollback verified/i);
  }
 }
 for(const args of [['sys','Logging'],['sys','Application service'],['app','Template'],['asm','WAF policy'],
   ['ltm-dns/Cache',''],['','__proto__'],['app',['Application service']],[{},'Link']]){
  assert.equal(surveyReview(...args),null);
 }
});

test('combined failures stay distinct from a rejected creation and from unavailable staging',()=>{
 for(const [report,id,module,task] of [[initial,'cache','ltm-dns','Cache'],[initial,'resolver','ltm-dns','Resolver'],
   [corrections,'app','app','Application service']]){
  verify(report,id,['CLEAN','REJECTED 01020036:3']);
  assert.match(outcome(module,task),/accepted creation alone.*rejected creation and deletion together with 01020036:3/);
 }
 verify(initial,'logging',clean,stage);
 assert.match(outcome('security','Logging profile'),/ASM VE validated.*APM VE stopped during staging/);
 assert.doesNotMatch(outcome('security','Logging profile'),/01020036/);
 verify(initial,'address-list',clean,stage);
 verify(initial,'url-filter',stage,clean);
 assert.match(outcome('afm','Address list'),/ASM VE validated.*APM VE stopped/);
 assert.match(outcome('swg','URL filter'),/APM VE validated.*ASM VE stopped/);
 verify(initial,'dos',['CLEAN','REJECTED 01070295:3'],stage);
 for(const pair of [['afm','DoS profile'],['security','DoS protection']]){
  assert.match(outcome(...pair),/accepted creation alone.*combined reversal with 01070295:3.*APM VE stopped/);
 }
});

test('standalone forward refusals remain distinct from the linked APM pair',()=>{
 verify(initial,'access-policy',stage,['REJECTED 01071c08:3','SKIPPED']);
 verify(initial,'access',stage,['REJECTED 01071146:3','SKIPPED']);
 const report=access.reports[1];
 assert.ok(report.accepted.includes('typed/forward'));
 assert.deepEqual(report.rejected.find(r=>r.label==='typed/combined'),{label:'typed/combined',code:'01070295:3'});
 assert.match(outcome('apm','Access policy'),/standalone policy.*01071c08:3.*linked pair.*01070295:3/);
 assert.match(outcome('apm','Access profile'),/unlinked profile.*01071146:3.*linked pair.*01070295:3/);
});

test('staging failure is not an MCPD verdict and nearby controls cannot cover different drafts',()=>{
 for(const id of ['irule','datacenter','gtm-pool','analytics','lsn','pem','fps'])verify(initial,id,stage);
 for(const id of ['irule-body','link','rule-list','policy'])verify(corrections,id,stage);
 for(const row of [['ltm','iRule'],['irules','Rule reference'],['gtm','Data center'],['gtm','DNS pool'],
   ['avr','Analytics profile'],['cgnat','Translation settings'],['pem','Enforcement policy'],
   ['fps','Protection profile'],['lc','Link']]){
  assert.match(outcome(...row),/staging.*MCPD verdict/);
  assert.doesNotMatch(outcome(...row),/MCPD rejected/);
 }
 for(const row of [['irules','Rule attachment'],['afm','Rule list'],['afm','Firewall policy'],
   ['gtm','Wide IP']])assert.match(outcome(...row),/did not test|no paired survey result/);
 const dns=outcome('gtm','DNS listener');
 assert.match(dns,/Both GTM and LTM copies accepted the listener command with its VLAN during validation/);
 assert.match(dns,/01070335:3.*01020036:3.*01020066:3/);
 assert.match(dns,/combined creation and removal did not pass/);
 assert.deepEqual(visibility.profiles.map(p=>p.namespaces['gtm pool a']),['HIDDEN','HIDDEN']);
});

test('both VEs distinguish syntax errors from a quoted iRule with a validation failure message',()=>{
 for(const id of ['lsn-members','lsn','pem','fps','irule','irule-body','irule-compact']){
  verify(stages,id,['STAGE_SYNTAX_UNEXPECTED','SKIPPED']);
 }
 verify(stages,'irule-quoted',['INCONCLUSIVE','SKIPPED']);
 for(const id of ['irule-quoted','template'])verify(detail,id,['SUBMIT_FAILURE','SKIPPED']);
 assert.match(outcome('cgnat','LSN pool'),/unexpected token during staging/);
 for(const pair of [['irules','Rule reference'],['ltm','iRule']]){
  assert.match(outcome(...pair),/three inline.*quoted body.*failure messages without a confirmed MCPD code/);
 }
});

test('attachment guidance requires the empty rule list restored by the preview',()=>{
 const op=extendedOperation('irules','Rule attachment');
 const sample=b.find(row=>row.module===op.module&&row.task===op.task);
 const {outcome,remedy}=surveyReview(op.module,op.task);
 assert.match(outcome,/did not test attachment to an existing virtual server/);
 assert.match(remedy,/existing return-only HTTP_REQUEST rule/);
 assert.match(remedy,/TCP and HTTP profiles and no rules attached/);
 assert.match(remedy,/keeps the original rule/);
 assert.equal(op.inverse(op,sample.before),'modify ltm virtual /Common/qa_vip rules none');
 assert.throws(()=>op.inverse(op,sample.after));
 assert.throws(()=>op.inverse(op,sample.before.replace('/Common/http { }','')));
 assert.throws(()=>op.inverse(op,sample.before.replace('HTTP_REQUEST','CLIENT_ACCEPTED')));
 assert.equal(extendedQualified(op.module,op.task),false);
});

test('discarded and inconclusive controls cannot stand in for a live recovery receipt',()=>{
 verify(initial,'nameserver',['CLEAN','INCONCLUSIVE']);
 for(const id of ['dns-first','dns-pair','traffic-group','device-group'])verify(corrections,id,clean);
 for(const id of ['schedule','partition','telemetry'])verify(initial,id,clean);
 if(!extendedQualified('sys','DNS resolvers'))assert.match(outcome('sys','DNS resolvers'),/inconclusive.*replacement/);
 assert.match(outcome('analytics','Telemetry export'),/left an empty analytics stanza/);
 for(const [module,task] of [['auth','Partition'],['cm','Traffic group'],['cm','Device group'],['urldb','Database settings']]){
  if(!extendedQualified(module,task))assert.match(outcome(module,task),/discarded transactions/);
 }
});
