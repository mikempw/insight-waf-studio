import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {reviews} from '../public/reporting-task-review.mjs';
import {taskEvidence} from '../public/task-evidence.mjs';
import {groups} from './rc29-module-groups.mjs';

const [subscriber,reports,stats,alerts]=reviews;
const read=name=>JSON.parse(readFileSync(new URL('./'+name+'.json',import.meta.url),'utf8'));
const sha=text=>createHash('sha256').update(text+'\n').digest('hex');
const clone=op=>JSON.parse(JSON.stringify(op.example));
function review(op,edit=()=>{},status='REVIEW'){
 const input=clone(op);
 edit(input);
 const before=structuredClone(input);
 const result=op.review(input);
 assert.deepEqual(input,before);
 assert.deepEqual([result.module,result.task,result.status],[op.module,op.task,status]);
 for(const key of ['nativeVerified','rollbackVerified','deploymentEnabled','productionApproved'])assert.equal(result[key],false);
 for(const key of ['changes','warnings','blockers','restore']){
  assert.ok(Array.isArray(result[key])&&result[key].every(s=>typeof s==='string'&&s.length));
 }
 assert.ok(result.restore.length&&result.warnings.includes(taskEvidence(op.module,op.task).next));
 assert.equal(result.blockers.length>0,status==='BLOCK');
 assert.doesNotMatch(JSON.stringify(result),/\b(?:PASS|VERIFIED|ACCEPTED|READY|tmsh)\b/);
 return result;
}
const block=(op,edit)=>review(op,edit,'BLOCK');

test('prior appliance evidence concerns a gate rule, default analytics inheritance and a description, never these measurements',()=>{
 const data=read('ve-synthetic'),enabled=read('ve-enabled');
 for(const [i,module,text] of [[26,'avr','ltm profile analytics /Common/qa_avr { defaults-from /Common/analytics }'],
  [17,'fps','security anti-fraud profile /Common/qa_fps { description qa }']]){
  const entry=enabled[i];
  assert.ok(data[module].includes(text));
  assert.deepEqual([entry.module,entry.sha256,entry.mode,entry.version,entry.build,entry.status,entry.unchanged],
   [module,sha(text),'verify-merge','17.5.1.6','0.0.25','ACCEPTED',true]);
 }
 const digest=sha(groups.services.inputs.pem);
 assert.equal(read('rc29-provisioned').pem,digest);
 assert.ok(read('rc46-recovery').some(([key,mode,n])=>
  key==='17.5.1.6/0.0.25/'+groups.services.levels.join(',')+'/'+digest&&mode==='live'&&n===1));
 for(const op of reviews)assert.equal(taskEvidence(op.module,op.task).scope,'missing');
});

for(const op of reviews)test(op.task+' reviews typed local inputs only and never mutates the original',()=>{
 const {changes}=review(op);
 assert.ok(changes.length);
 assert.ok(Object.isFrozen(op.example.before));
 for(const edit of [
  p=>p.after.extra='never-echo-this',
  p=>p.before=null,
  p=>p.approved=true,
  p=>p.command='never-echo-this',
  p=>p.after=Object.create(p.after),
  p=>p.after[Symbol('secret')]='never-echo-this'
 ]){
  const input=clone(op);
  edit(input);
  assert.throws(()=>op.review(input),error=>!error.message.includes('never-echo-this'));
 }
 if(op!==stats)block(op,p=>p.after=p.before);
});

test('subscriber identity, both policy versions, lifetime and session drain are checked independently',()=>{
 block(subscriber,p=>p.drainPlanned=false);
 block(subscriber,p=>p.after.identity='address');
 review(subscriber,p=>{p.addressesShared=false;p.after.identity='address'});
 block(subscriber,p=>p.after.idleSeconds=3600);
 block(subscriber,p=>p.before.fallback='/Common/lost');
 block(subscriber,p=>p.after.policy='/Common/missing');
 assert.throws(()=>review(subscriber,p=>p.after.lifetimeSeconds=-1));
 assert.throws(()=>review(subscriber,p=>p.policies.push('/Common/REGULAR')));
 assert.match(review(subscriber,p=>p.after.fallback=p.after.policy).warnings.join(' '),/same policy/);
 assert.match(review(subscriber).restore.join(' '),/idleSeconds to 600/);
});

test('report frequencies match the discovered HTTP topic and require both old and new schedules to fit',()=>{
 const recorded=read('rc30-topics');
 assert.equal(recorded.result,'INSPECTED');
 assert.equal(recorded.proposalVerified,false);
 const topic=recorded.topics['analytics http scheduled-report'];
 assert.deepEqual(topic.frequency,['every-6-hours','every-12-hours','every-24-hours','every-week','every-month']);
 for(const frequency of topic.frequency)review(reports,p=>{
  p.retentionHours=744;p.after.frequency=frequency;p.after.includeTotal=false;
 });
 block(reports,p=>p.retentionHours=23);
 block(reports,p=>p.samplePeriodSeconds=21601);
 review(reports,p=>p.samplePeriodSeconds=21600);
 block(reports,p=>{p.retentionHours=743;p.after.frequency='every-month'});
 block(reports,p=>p.before.smtp='/Common/missing');
 assert.throws(()=>review(reports,p=>p.after.frequency='every-hour'));
 assert.throws(()=>review(reports,p=>p.after.includeTotal='true'));
 assert.throws(()=>review(reports,p=>p.after.smtp='operator@example.invalid'));
});

test('statistics use deltas and an explicit source without mixing synthetic and entered readings',()=>{
 const example=review(stats).changes.join(' ');
 assert.match(example,/Synthetic example.*120 requests.*1 failure over.*2\.00 requests per second/);
 const manual=review(stats,p=>p.before.source=p.after.source='manual');
 assert.match(manual.changes.join(' '),/Manually entered sample/);
 for(const edit of [p=>p.before.source='manual',p=>p.before.epoch='different',p=>p.before.virtual='/Common/other',
  p=>p.after.elapsedSeconds=0,p=>p.after.requests=440,p=>p.after.failures=0,p=>p.after.failures=200]){
  assert.deepEqual(block(stats,edit).changes,[]);
 }
 block(stats,p=>p.maxFailures=0);
 block(stats,p=>p.expectedRequests++);
 for(const edit of [p=>p.after.source='device',p=>p.before.requests=1.2,p=>p.after.requests=2**54,p=>p.before.failures=501])
  assert.throws(()=>review(stats,edit));
});

test('alerts require the intended receiver, redaction, labeled event counts and a clean negative control',()=>{
 assert.match(review(alerts).warnings.join(' '),/Synthetic example/);
 assert.match(review(alerts,p=>p.probe.source='manual').warnings.join(' '),/Manually entered sample/);
 assert.match(review(alerts,p=>p.probe=null).warnings.join(' '),/No alert delivery/);
 for(const edit of [p=>p.before.redact=false,p=>p.after.redact=false,p=>p.receivers.shift(),p=>p.probe.unexpectedAlerts=1,
  p=>p.probe.receiver=p.before.receiver,p=>p.probe.receivedAlerts=0,p=>p.probe.receivedAlerts=2])block(alerts,edit);
 for(const edit of [p=>p.probe.source='ve',p=>p.probe.cleanRequests=0,p=>p.probe.payload='sensitive'])assert.throws(()=>review(alerts,edit));
});

test('both direct report readbacks bind the six-hour example only and never imply delivery',()=>{
 const pins=[
  "3d8bec641af6b541db38126b776ed469dd402ae4e23a73e101c4dc4783fdcf69",
  "d57a45b5bff82261030e28686753f45031bf766c9369b5760278496a5cab2aa0",
  "bec543f034d829373724a9b27c666c516d5518ed5e5d9f080d68fb1d2eef189e",
  "a887b555ad891afbb2a7afc052b6b79362027686cb83e9db98273ac28ee42f09"
];
 const rows=['report-survey-107-1','report-survey-107-2','report-107-1','report-107-2'].map((name,i)=>{
  const raw=readFileSync(new URL('../evidence/'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(raw).digest('hex'),pins[i]);
  const row=JSON.parse(raw);
  assert.equal(row.source,'561ee49d87f7db2d52a6683057f6b96cb3839727');
  assert.equal(row.slot,i%2+1);
  assert.equal(row.row,42);
  assert.ok(row.baselineMatched&&row.managementRestored&&row.grantClosed&&row.result.cleanup);
  assert.equal(row.result.deliveryVerified,false);
  assert.equal(row.result.deploymentEnabled,false);
  assert.equal(row.result.rollbackVerified,i>=2);
  return row;
 });
 assert.equal(new Set(rows.map(v=>v.grant)).size,4);
 for(const i of [0,1]){
  const {checks}=rows[i].result;
  assert.equal(rows[i].result.status,'DISCARDED');
  assert.deepEqual(checks.map(c=>c.verdict),['CLEAN','REJECTED 01071523:3','CLEAN','CLEAN','REJECTED 01020066:3','CLEAN','CLEAN','CLEAN']);
  const {result,started}=rows[i+2];
  assert.ok(started>rows[i].finished);
  assert.equal(result.status,'RESTORED');
  assert.equal(result.postStateInverse,'CLEAN');
  assert.deepEqual(result.controls,{MISSING:checks[1].verdict,DUPLICATE:checks[4].verdict});
  for(const [field,h] of [['proposal',6],['inverse',24]])
   assert.equal(result[field],createHash('sha256').update('modify analytics http scheduled-report /Common/studio_http frequency every-'+h+'-hours').digest('hex'));
 }
 const seen=r=>r.warnings.some(w=>w.includes('Both lab VEs'));
 assert.ok(seen(review(reports)));
 assert.ok(!seen(review(reports,p=>p.after.frequency='every-12-hours')));
 assert.ok(!seen(review(reports,p=>p.after.includeTotal=false)));
 assert.ok(!seen(block(reports,p=>p.smtpProfiles=[])));
});
