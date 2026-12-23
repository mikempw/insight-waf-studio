import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {inverses} from './rc70-inverse.mjs';
import {prefixScript} from './rc60-prefix.mjs';
import {change,undo} from './rc49-service.mjs';
import {dualUndo} from './rc29-network.mjs';
import {isInspection} from './rc57-authority.mjs';
import {serviceIds,inverseQualification} from '../lib/service-qualification.mjs';
import evidence from './rc70-live.json' with {type:'json'};

test('the edited state precedes the inverse without a forward modify',()=>{
 const rows=inverses();
 assert.equal(rows.length,16);
 for(const id of serviceIds){
  const group=rows.filter(x=>x.id===id);
  assert.deepEqual(group.map(r=>r.stage),['post','post-cleanup','restore','restore-cleanup']);
  const setup=group[0].commands;
  assert.equal(setup.length,8);
  assert.match(setup[6],/^create ltm pool .*qa_backend_b:8443 \{ priority-group 15 \}/);
  assert.deepEqual(group[1].commands,setup.concat(dualUndo));
  assert.deepEqual(group[2].commands,setup.concat(undo));
  assert.deepEqual(group[3].commands,setup.concat(undo,dualUndo));
 }
 const script=prefixScript('','inverse70');
 assert.equal(script.match(/^check [0-9]+ /gm).length,16);
 assert.ok(!script.includes(change));
 assert.doesNotMatch(script,/submit cli transaction|tmsh -q (create|modify|delete)/);
 assert.ok(isInspection('inverse70')&&!isInspection('inverse70-apply'));
 const digest=createHash('sha256').update(JSON.stringify(rows.map(r=>r.commands))).digest('hex');
 for(const row of evidence)assert.equal(row.suite,digest);
});

test('require complete evidence and reject elevated conclusions',()=>{
 const result=inverseQualification(evidence);
 assert.equal(result.independentRestoreBatches,16);
 assert.equal(result.rollbackVerified,false);
 for(const change of [r=>r.pop(),r=>r[0]=r[1],r=>r[1].accepted.pop(),
  r=>r[0].accepted.reverse(),r=>r[0].unchanged=false,r=>r[0].rollbackVerified=true,
  r=>r[0].deploymentEnabled=true,r=>r[1].suite='x',r=>r[1].error=true]){
  const copy=structuredClone(evidence);
  change(copy);
  assert.throws(()=>inverseQualification(copy));
 }
});
