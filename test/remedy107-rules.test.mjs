import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {ruleRemedies} from './remedy107-rules.mjs';
import {fixedRuleControls,fixedRulePlan} from '../lib/fixed-rule106.mjs';
import {stageVectors,stageScope} from './stage106-cases.mjs';
import history from '../evidence/stage-106-controls.json' with {type:'json'};
import discovery from './rc30-topics.json' with {type:'json'};

const rows=ruleRemedies();
test('rule and template diagnostics only allow the five frozen, single-line control pairs',()=>{
 assert.throws(()=>ruleRemedies(undefined),/RULE_REMEDY_SCOPE/);
 assert.throws(()=>ruleRemedies('arbitrary'),/RULE_REMEDY_SCOPE/);
 assert.throws(()=>rows.pop());
 assert.equal(createHash('sha256').update(JSON.stringify(rows)).digest('hex'),
  '810517f29aa4f63f278a73ea1675302f52bcb56b96a34cc20a0cad877820d36e');
 assert.deepEqual(rows.map(([id])=>id),['irule-quoted','irule-local','template','template-module','template-version']);
 for(const row of rows){
  const [id,forward,undo]=row;
  assert.throws(()=>{row[1]='other'});
  assert.equal(row.length,3);
  assert.match(id,/^[a-z-]+$/);
  assert.match(forward,/^create [a-zA-Z0-9_./{}" -]{1,150}$/);
  assert.match(undo,/^delete (?:ltm rule \/Common\/qa_rule|sys application template \/Common\/qa_template)$/);
  assert.doesNotMatch(forward,/edit |implementation|presentation|run-as|actions|submit|save /);
 }
});

test('earlier discarded controls were inconclusive and had no combined verdict on either original VE',()=>{
 assert.equal(history.scope,stageScope());
 assert.deepEqual(history.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const row of [rows[0],rows[2]]){
  const [id]=row;
  assert.deepEqual(row,stageVectors().find(r=>r[0]===id));
  for(const result of history.results){
   assert.equal(result.validationOnly,true);
   assert.equal(result.status,'DISCARDED');
   assert.deepEqual(result.checks.filter(c=>c.id===id),[{id,forward:'INCONCLUSIVE',combined:'SKIPPED'}]);
  }
 }
});

test('relative and absolute rule probes preserve the detached body, target and inverse',()=>{
 const body=fixedRuleControls.detached.split('\n')[1].trim();
 assert.equal(body,'when HTTP_REQUEST { return }');
 const initial='sys provision ltm { level nominal }\nsys provision asm { level nominal }\n';
 const plan=fixedRulePlan(stageVectors().find(([id])=>id==='irule')[1],initial);
 assert.equal(plan.merge,fixedRuleControls.detached);
 for(const [i,[,command,undo]] of rows.slice(0,2).entries()){
  assert.equal(command,'create ltm rule '+(i?'':'/Common/')+'qa_rule "'+body+'"');
  assert.equal(undo,plan.undo);
  assert.throws(()=>fixedRulePlan(command,initial));
 }
});

test('template controls change only the discovered prerequisites for the measured build',()=>{
 assert.deepEqual([discovery.version,discovery.build,discovery.result,discovery.proposalVerified],
  ['17.5.1.6','0.0.25','INSPECTED',false]);
 const fields=discovery.topics['sys application template'];
 for(const key of ['description','requires-modules','requires-bigip-version-min','requires-bigip-version-max'])
  assert.deepEqual(fields[key],[]);
 const [control,modules,version]=rows.slice(2);
 assert.equal(modules[1],control[1]+' requires-modules add { ltm }');
 assert.equal(version[1],control[1]+' requires-bigip-version-min 17.5.1.6 requires-bigip-version-max 17.5.1.6');
 for(const row of [control,modules,version])assert.equal(row[2],'delete sys application template /Common/qa_template');
});
