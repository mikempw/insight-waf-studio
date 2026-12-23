import {test} from 'node:test';
import assert from 'node:assert/strict';
import {resumeCases,checkpointCases} from './rc72-resume.mjs';
import {dualUndo} from './rc29-network.mjs';
import {controllerUndo} from './rc49-service.mjs';
import {isInspection} from './rc57-authority.mjs';
import {prefixScript} from './rc60-prefix.mjs';
import {cleanupQualification} from '../lib/service-qualification.mjs';
import generated from './rc72-live.json' with {type:'json'};
import controller from './rc72-controller.json' with {type:'json'};

test('no completed delete is repeated at any of seven interruption boundaries',()=>{
 for(const [op,rows,order] of [['resume72',resumeCases(),dualUndo],['checkpoint72',checkpointCases(),controllerUndo]]){
  assert.ok(isInspection(op)&&!isInspection(op+'-write'));
  const script=prefixScript('',op);
  assert.equal(script.match(/^check [0-9]+ /gm).length,24);
  assert.doesNotMatch(script,/submit cli transaction|tmsh -q (create|modify|delete)/);
  for(let i=0;i<rows.length;i+=2){
   const {id,commands}=rows[i],n=Number(id.at(-1));
   const remaining=order.slice(n);
   assert.equal(commands.length,8-n);
   assert.deepEqual(commands.map(c=>'delete '+c.split(' ').slice(1,4).join(' ')).sort(),remaining.toSorted());
   assert.equal(rows[i+1].id,id);
   assert.deepEqual(rows[i+1].commands,commands.concat(remaining));
  }
 }
});
test('both orderings and both original VE profiles are required for validation-only evidence',()=>{
 const report=cleanupQualification(generated,controller);
 assert.equal(report.acceptedBatches,96);
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.productionQualified,false);
 assert.throws(()=>cleanupQualification(controller,generated));
 for(const mutate of [r=>r.pop(),r=>r[0]=r[1],r=>r[0].suite='x',r=>r[1].accepted.reverse(),
  r=>r[0].unchanged=false,r=>r[1].rollbackVerified=true,r=>r[1].deploymentEnabled=true]){
  for(const n of [0,1]){
   const rows=structuredClone([generated,controller]);
   mutate(rows[n]);
   assert.throws(()=>cleanupQualification(...rows));
  }
 }
});
