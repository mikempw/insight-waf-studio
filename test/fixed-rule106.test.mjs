// Offline projections only. Stored verify-merge receipts cover their exact
// inputs, never the new edit, a transaction commit or an inverse.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {fixedRuleControls,fixedRulePlan,fixedRuleReadback,fixedRuleRestored} from '../lib/fixed-rule106.mjs';
import {operations} from '../public/ltm-operations.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import {accessfixExamples} from '../public/rc91-accessfix-examples.mjs';
import historical from './rc29-historical.json' with {type:'json'};
import paired from './rc91-ve-matrix-accessfix.json' with {type:'json'};
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import followup from '../evidence/extended-106-corrections.json' with {type:'json'};

const hash=s=>createHash('sha256').update(s).digest('hex');
const op=name=>operations.find(o=>o.task===name);
const create=op('iRule').compile(op('iRule'));
const attach=op('Rule attachment').compile(op('Rule attachment'));
const both=create+'\n'+attach;
const remove='delete ltm rule /Common/qa_rule';
const detach='modify ltm virtual /Common/qa_vip rules none';
const fixed='ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\n';
const tcp='ltm profile tcp Common/tcp { }\n',http='ltm profile http Common/http { }\n';
const listener='ltm virtual Common/qa_vip {\n    destination Common/192.0.2.80:80\n    ip-protocol tcp\n'+
 '    profiles {\n        Common/tcp { }\n        Common/http { }\n    }\n}\n';
const attached=listener.slice(0,-2)+'    rules {\n        Common/qa_rule\n    }\n}\n';
const expected='ltm virtual /Common/qa_vip { destination /Common/192.0.2.80:80 ip-protocol tcp '+
 'profiles { /Common/tcp { } /Common/http { } } rules { /Common/qa_rule } }\n';
const levels=id=>'sys provision ltm { level nominal }\nsys provision '+id+' { level nominal }\nsys provision avr { level none }\n';
const base=levels('asm')+tcp+http+listener;
const post=levels('asm')+tcp+http+fixed+attached;

test('historical payload hashes match the precise declarations and both inline variants still lack a verdict',()=>{
 assert.equal(create,op('Rule reference').compile(op('Rule reference')));
 for(const [name,task] of [['detached','ltm/iRule'],['listener','irules/Rule attachment']]){
  const fixture=mergeExamples.find(r=>r.tasks.includes(task));
  assert.equal(fixedRuleControls[name],fixture.text);
  assert.equal(hash(fixedRuleControls[name]),fixture.sha256);
 }
 assert.equal(fixedRuleControls.detached,fixed);
 const receipt=historical.rows.find(r=>r.module==='irules');
 assert.equal(receipt.sha256,hash(fixedRuleControls.listener));
 assert.equal(receipt.status,'ACCEPTED');
 assert.equal(historical.mode,'verify-merge');
 for(const [record,id] of [[initial,'irule'],[followup,'irule-body']]){
  assert.equal(record.results.length,2);
  for(const report of record.results)
   assert.deepEqual(report.checks.find(c=>c.id===id),{id,forward:'STAGE',combined:'SKIPPED'});
 }
});

test('the paired HTTP hook receipt included a complete service and never grants a standalone pass',()=>{
 const cases=accessfixExamples(),index=cases.findIndex(c=>c.id==='hook-fix-default');
 assert.equal(paired.inputs,hash(JSON.stringify(cases.map(c=>hash(c.text)))));
 assert.deepEqual([paired.version,paired.build,paired.validationOnly,paired.rollbackVerified],
  ['17.5.1.6','0.0.25',true,false]);
 assert.deepEqual(paired.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 for(const observations of paired.reports)assert.deepEqual(observations[index],[0,'ACCEPTED']);
 const hook=cases[index].text;
 assert.ok(hook.includes(fixed.replace('qa_rule','path91_rule')));
 assert.ok(hook.includes('rules { /Common/path91_rule }'));
 assert.ok(hook.includes('apm profile access '));
 assert.notEqual(hash(hook),fixedRulePlan(both,base).mergeHash);
});

for(const profile of ['asm','apm']){
 const prior=levels(profile);
 for(const [name,commands,before,desired,merge,undo] of [
  ['detached',create,prior,prior+fixed,fixed,remove],
  ['attachment',attach,prior+tcp+http+fixed+listener,prior+tcp+http+fixed+attached,expected,detach],
  ['create and attach',both,prior+tcp+http+listener,prior+tcp+http+fixed+attached,fixed+expected,detach+'\n'+remove]
 ])test(profile+' + LTM '+name+' preserves all projected dependencies and the exact inverse',()=>{
  const plan=fixedRulePlan(commands,before);
  assert.equal(plan.merge,merge);
  assert.equal(plan.undo,undo);
  assert.equal(plan.baselineHash,hash(before));
  assert.equal(plan.mergeHash,hash(merge));
  assert.equal(plan.decision,'REVIEW');
  for(const key of ['applianceVerified','rollbackVerified','productionApproved','deploymentEnabled'])assert.equal(plan[key],false);
  assert.ok(Object.isFrozen(plan));
  assert.equal(fixedRuleReadback(commands,before,plan.desired,undo),true);
  assert.equal(fixedRuleReadback(commands,before,desired.replaceAll('\n','\r\n'),undo),true);
  assert.equal(fixedRuleRestored(commands,before,before,undo),true);
  assert.throws(()=>fixedRuleReadback(commands,before,before,undo));
  assert.throws(()=>fixedRuleRestored(commands,before,desired,undo));
  for(const script of [undo+'\n',undo+' extra',undo+'\n'+undo,remove+'\n'+detach,'',null]){
   assert.throws(()=>fixedRuleReadback(commands,before,desired,script),/FIXED_RULE_INVERSE/);
   assert.throws(()=>fixedRuleRestored(commands,before,before,script),/FIXED_RULE_INVERSE/);
  }
 });
}

test('a pre-existing rule survives attachment and is never deleted by the attachment inverse',()=>{
 const before=base+fixed;
 assert.throws(()=>fixedRulePlan(both,before));
 assert.throws(()=>fixedRulePlan(attach,base),/FIXED_RULE_REFERENCE/);
 assert.throws(()=>fixedRulePlan(attach,post));
 assert.throws(()=>fixedRuleReadback(attach,before,post,detach+'\n'+remove));
 assert.throws(()=>fixedRuleRestored(attach,before,base,detach));
 assert.throws(()=>fixedRuleRestored(both,base,before,detach+'\n'+remove));
 assert.throws(()=>fixedRuleReadback(both,base,post.replace(fixed,''),detach+'\n'+remove));
});

test('only the typed fixed event, matching targets and dependency order are representable',()=>{
 for(const command of [undefined,null,[],{},'',create+'\n',create+'\n'+create,attach+'\n'+create,
  both+'\n'+attach,both.replace('modify','create'),attach.replace('qa_rule','other')+'\n'+attach,
  both.replace('rules { /Common/qa_rule','rules { /Common/other'),create.replace('HTTP_REQUEST','HTTP_RESPONSE'),
  create.replace('return','return 1'),create.replace('return','return; return'),create.replace('return','return\nreturn'),
  create.replace('qa_rule','recursive'),create.replace('qa_rule','a b'),create.replace('Common','Other'),
  create.replace('qa_rule','../other'),attach.replace('qa_vip','qa_vip; quit'),fixed,remove,detach])
  assert.throws(()=>fixedRulePlan(command,base));
 const renamed=fixedRulePlan(both.replaceAll('qa_rule','qa_2').replaceAll('qa_vip','vip-2'),base.replace('qa_vip','vip-2'));
 assert.equal(renamed.merge,(fixed+expected).replaceAll('qa_rule','qa_2').replaceAll('qa_vip','vip-2'));
 assert.equal(renamed.undo,(detach+'\n'+remove).replaceAll('qa_rule','qa_2').replaceAll('qa_vip','vip-2'));
});

test('reject missing, duplicate, unexpected and incompatible dependencies before and after an edit',()=>{
 for(const contents of [base,post]){
  const check=bad=>contents===base?fixedRulePlan(both,bad):fixedRuleReadback(both,base,bad,detach+'\n'+remove);
  for(const bad of [contents.replace(tcp,''),contents.replace(http,''),contents+tcp,contents+listener,
   contents.replace('avr { level none','avr { level nominal'),contents.replace('asm','gtm'),contents.replace('ltm { level','gtm { level'),
   contents.replace('tcp { }\n        Common/http','tcp { }\n        Common/tcp'),contents.replace('ip-protocol tcp','ip-protocol udp'),
   contents.replace('ip-protocol tcp','ip-protocol tcp pool Common/other'),contents.replace('192.0.2.80','192.0.2.999'),
   contents.replace(':80',':65536'),contents.replace('profiles {','profiles { Common/clientssl { }'),
   contents.replace('qa_vip','QA_VIP'),contents.slice(0,-2),contents+'ltm pool /Common/foreign { }\n',
   contents+'unparsed',contents.replace('profiles {','rules { Common/other } profiles {')])assert.throws(()=>check(bad));
 }
 for(const bad of [post.replace('192.0.2.80','192.0.2.81'),post.replace('asm','apm'),post+fixed,
  post.replace('Common/qa_rule\n','Common/other\n'),post.replace('Common/qa_rule\n','Common/qa_rule Common/other\n')])
  assert.throws(()=>fixedRuleReadback(both,base,bad,detach+'\n'+remove));
 assert.throws(()=>fixedRuleRestored(both,base,base.replace('asm','apm'),detach+'\n'+remove));
});

test('unrecognized bodies never reach an attachment payload or a successful readback',()=>{
 for(const altered of [fixed.replace('return','return 1'),fixed.replace('return','return; return'),
  fixed.replace('return','return\n        return'),fixed.replace('HTTP_REQUEST','HTTP_RESPONSE'),
  fixed.replace('when HTTP_REQUEST','when\nHTTP_REQUEST'),fixed.replace('qa_rule','QA_RULE'),fixed+fixed]){
  assert.throws(()=>fixedRulePlan(attach,base+altered));
  assert.throws(()=>fixedRuleReadback(create,levels('asm'),levels('asm')+altered,remove));
 }
});
