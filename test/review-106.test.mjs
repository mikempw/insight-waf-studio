import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {operations} from '../public/ltm-operations.mjs';
import {defaults,compile} from '../public/policy.mjs';
import {fixedRulePlan} from '../lib/fixed-rule106.mjs';

const file=fileURLToPath(new URL('../scripts/review-106.mjs',import.meta.url));
function review(mode,input,code=0){
 const result=spawnSync(process.execPath,[file,mode],{input,encoding:'utf8',timeout:30000});
 assert.equal(result.status,code,result.stderr);
 assert.doesNotMatch(result.stdout+result.stderr,/private_sample/);
 if(code===1){assert.equal(result.stdout,'');return}
 const value=JSON.parse(result.stdout);
 assert.equal(value.deploymentEnabled,false);
 assert.equal(value.productionApproved,false);
 return value;
}
test('offline CLI compares supplied fixed-rule projections and rejects ambiguous inputs',()=>{
 const op=operations.find(o=>o.task==='iRule');
 const commands=op.compile(op);
 const before='sys provision ltm { level nominal }\nsys provision asm { level nominal }\n';
 const {desired:post,undo}=fixedRulePlan(commands,before);
 assert.equal(review('fixed-rule',JSON.stringify({commands,before})).comparison,'MODEL_ONLY');
 assert.equal(review('fixed-rule',JSON.stringify({commands,before,post,undo,restored:before})).comparison,'MATCHED_SUPPLIED_LISTINGS');
 for(const bad of [JSON.stringify({commands,before,post,undo,restored:post}),JSON.stringify({commands,before,extra:'private_sample'}),
  '{"commands":"private_sample","commands":"other"}','x'.repeat(1048577)])
  review('fixed-rule',bad,1);
});
test('offline CLI distinguishes recorded WAF fixture from supplied policy',()=>{
 assert.equal(review('waf-example','').fixtureOnly,true);
 const raw=JSON.stringify(compile({...defaults(),name:'private_sample'}));
 assert.equal(review('waf-draft',raw,2).nameMatches,false);
 review('waf-draft','{"private_sample":1}',1);
});
