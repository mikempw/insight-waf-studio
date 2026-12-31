import {test} from 'node:test';
import assert from 'node:assert/strict';
import {reviews} from '../public/service-task-review.mjs';
import {taskComparison} from '../public/task-comparison.mjs';
import {remedyCases} from './remedy107.mjs';
import inspected from './rc30-topics.json' with {type:'json'};
import linkRecord from './rc41-link.json' with {type:'json'};
import controls from '../evidence/extended-106-corrections.json' with {type:'json'};
import initial from '../evidence/remedy-107-controls.json' with {type:'json'};
import exact from '../evidence/remedy-107-exact.json' with {type:'json'};
const [user,provider,workspace,plugin,template,lc]=reviews;

function review(entry,patch={}){
 const input=structuredClone({...entry.example,...patch}),original=structuredClone(input);
 const result=entry.review(input);
 assert.deepEqual(original,input);
 assert.equal(result.module,entry.module);
 assert.equal(result.task,entry.task);
 assert.equal(result.status,result.blockers.length?'BLOCK':'REVIEW');
 assert.ok(result.restore.length);
 for(const flag of ['rollbackVerified','nativeVerified','deploymentEnabled','productionApproved'])assert.equal(result[flag],false);
 return result;
}
function blocked(entry,patch,pattern){
 const result=review(entry,patch);
 assert.equal(result.status,'BLOCK');
 assert.match(result.blockers.join(' '),pattern);
}

test('six metadata tasks compare the selected fields and reject credentials, code and executable artifacts',()=>{
 assert.deepEqual(reviews.map(e=>e.module+'/'+e.task),[
  'auth/User role','auth/Authentication provider','ilx/Workspace','ilx/Plugin','app/Template','lc/Inbound load balancing'
 ]);
 for(const entry of reviews){
  assert.ok(Object.isFrozen(entry.example.before));
  const report=review(entry);
  assert.ok(report.changes.length);
  assert.equal(report.status,entry.module==='ilx'?'BLOCK':'REVIEW');
  blocked(entry,{after:entry.example.before},/Change at least one/);
  for(const key of ['password','secret','token','script','command','sourceCode','deploymentEnabled','__proto__']){
   assert.throws(()=>review(entry,{[key]:'private'}));
   assert.throws(()=>review(entry,{before:{...entry.example.before,[key]:'private'}}));
  }
  for(const raw of [null,'',[],{},Object.create(entry.example)])assert.throws(()=>entry.review(raw));
  assert.doesNotMatch(JSON.stringify(report),/"(?:script|command|password|token|archive|sourceCode)"\s*:/);
 }
});

test('account recovery and partition scope must survive a role change',()=>{
 blocked(user,{recoveryAccount:'SERVICE_OWNER'},/different account/);
 blocked(user,{recoveryAccessTested:false},/different account/);
 blocked(user,{account:'root'},/Built-in/);
 blocked(user,{partitions:[]},/inventory/);
 blocked(user,{roles:['operator']},/inventory/);
 blocked(user,{after:{partition:'all-partitions',role:'admin'}},/global administrator/);
 assert.throws(()=>review(user,{roles:['operator','OPERATOR']}));
 assert.match(review(user).restore.join(' '),/role to guest/);
});

test('role and partition changes preserve one assignment in both directions',()=>{
 const report=review(user,{partitions:['Apps','Reports'],after:{partition:'Reports',role:'operator'}});
 assert.equal(report.status,'REVIEW');
 assert.equal(report.changes.length,1);
 assert.match(report.changes[0],/guest on Apps to operator on Reports/);
 assert.match(report.restore[0],/operator on Reports.*guest on Apps/);
 assert.doesNotMatch(report.restore.join(' '),/operator on Apps|guest on Reports/);
});

test('provider choices follow inspected types and require mapped recovery and destination roles',()=>{
 assert.equal(inspected.proposalVerified,false);
 const source=inspected.topics['auth source'];
 for(const type of source.type.filter(name=>name!=='local')){
  const result=review(provider,{available:['local',type],tested:['local',type],mapped:[type],after:{type,fallback:true}});
  assert.equal(result.status,'REVIEW');
 }
 blocked(provider,{localRecoveryTested:false},/recovery sign-in/);
 blocked(provider,{tested:['local']},/sign-in tests/);
 blocked(provider,{mapped:[]},/role mappings/);
 assert.match(review(provider,{after:{type:'ldap',fallback:false}}).warnings.join(' '),/fallback is disabled/);
 assert.throws(()=>review(provider,{after:{type:'unsupported',fallback:true}}));
 assert.throws(()=>review(provider,{after:{type:'ldap',fallback:'true'}}));
});

test('remote provider switches need a tested local fallback for either direction',()=>{
 const remote=['ldap','radius'],available=['local',...remote];
 for(const fallback of [true,false]){
  const plan={available,mapped:remote,tested:remote,
   before:{type:'ldap',fallback},after:{type:'radius',fallback:!fallback}};
  blocked(provider,plan,/local fallback.*sign-in/);
  blocked(provider,{...plan,available:remote},/local fallback.*absent/);
  assert.equal(review(provider,{...plan,tested:available}).status,'REVIEW');
 }
});

test('workspace and plugin review always retain the persisted-after-discard hold',()=>{
 for(const entry of [workspace,plugin]){
  blocked(entry,{},/persisted.*discard/);
  blocked(entry,{archiveAvailable:false},/original archive/);
  blocked(entry,{dependenciesSaved:false},/consumer references/);
  blocked(entry,{provisioned:false},/provisioning/);
 }
 blocked(workspace,{after:{revision:'v2',extensions:['other']}},/extension used by/);
 blocked(plugin,{after:{workspace:'/Common/other',extension:'events'}},/Resolve events/);
 blocked(plugin,{workspaces:[{name:'/Common/events',extensions:['metrics']}]},/Resolve events/);
 assert.throws(()=>review(workspace,{consumers:[{plugin:'/Common/x',extension:'events',code:'private'}]}));
 assert.throws(()=>review(plugin,{consumers:['/Common/x;quit']}));
});

test('template version bounds, required inputs, prior inventory and VE validation failures are separate',()=>{
 assert.equal(controls.results.length,2);
 for(const row of controls.results){
  assert.equal(row.validationOnly,true);
  assert.deepEqual(row.checks.find(c=>c.id==='template'),{id:'template',forward:'INCONCLUSIVE',combined:'SKIPPED'});
 }
 blocked(template,{tmos:'17.5.1.7'},/version range/);
 blocked(template,{availableModules:[]},/module ltm/);
 blocked(template,{variableNames:['pool']},/variable name listener/);
 blocked(template,{originalTemplateSaved:false},/previous template/);
 blocked(template,{objectsSaved:false},/generated objects/);
 const after={...template.example.after,objects:['/Common/replacement']};
 assert.match(review(template,{after}).warnings.join(' '),/removed/);
 assert.throws(()=>review(template,{tmos:'17.5.1'}));
 assert.throws(()=>review(template,{variableNames:['pool=secret']}));
});

test('template commands and file validation keep distinct verdicts on both original VE profiles',()=>{
 const shared=[
  {id:'template',forward:'SUBMIT_FAILURE',combined:'SKIPPED'},
  {id:'template-module',forward:'STAGE_SYNTAX_UNEXPECTED',combined:'SKIPPED'},
  {id:'template-version',forward:'SUBMIT_FAILURE',combined:'SKIPPED'},
  {id:'template-merge',merge:'REJECTED 01070734:3'}
 ];
 for(const record of [initial,exact]){
  assert.deepEqual(record.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  for(const row of record.results){
   assert.equal(row.version,'17.5.1.6');
   assert.equal(row.validationOnly,true);
   assert.equal(row.status,'DISCARDED');
   const expected=record===initial?shared:[...shared,
    {id:'template-action',merge:'ACCEPTED'},{id:'template-presentation',merge:'ACCEPTED'}];
   assert.deepEqual(row.checks.filter(c=>c.id.startsWith('template')),expected);
  }
 }
 const result=review(template),guidance=result.warnings.join(' ');
 assert.equal(result.status,'REVIEW');
 assert.match(guidance,/description-only template command failed without a confirmed MCPD code\. File validation rejected .*01070734:3/);
 assert.match(guidance,/definition action with an implementation.*with and without a presentation section/);
 assert.match(guidance,/did not install .*generated objects or verify rollback/);
});

test('the template file is a fixed read-only example outside the editable metadata and deployment controls',()=>{
 const el=(tag,textContent='')=>({tag,textContent,children:[],setAttribute(){},
  append(...nodes){this.children.push(...nodes)},replaceChildren(...nodes){this.children=nodes}});
 const all=node=>[node,...node.children.flatMap(all)];
 const render=spec=>{
  const content=el('section'),drafts=new Map();
  const unexpected=()=>assert.fail('file preview must stay local');
  taskComparison({module:spec.module,task:spec.task,content,el,drafts,
   work:{state:unexpected,commit:unexpected},download:unexpected,$:unexpected});
  return {content,drafts};
 };
 const {content,drafts}=render(template);
 const file=Object.fromEntries(remedyCases().declarations)['template-action'];
 const example=content.children.find(n=>n.children[0]?.textContent.includes('detached template file'));
 const nodes=all(example),guidance=nodes.map(n=>n.textContent).join(' ');
 assert.deepEqual(nodes.filter(n=>n.tag==='pre').map(n=>n.textContent),[file]);
 assert.ok(nodes.every(n=>['details','summary','pre','p','h4'].includes(n.tag)&&!n.onclick));
 assert.match(guidance,/merge validation.*17\.5\.1\.6 build 0\.0\.25.*Neither installed/);
 assert.match(guidance,/qa_template is absent.*no service references it/);
 assert.match(guidance,/Remove only the newly created template.*Stop on drift.*full inventory.*rollback remain unverified/);
 assert.equal(drafts.size,0);
 const input=all(content).find(n=>n.tag==='textarea');
 const buttons=all(content).filter(n=>n.tag==='button');
 assert.deepEqual(buttons.map(n=>n.textContent),['Compare settings']);
 input.value=JSON.stringify({...template.example,name:'/Common/different'});
 input.oninput();
 buttons[0].onclick();
 assert.deepEqual([...drafts],[['compare/app/Template',input.value]]);
 assert.equal(all(content).find(n=>n.tag==='pre').textContent,file);
 assert.ok(!JSON.stringify([...drafts]).includes('implementation'));
 for(const other of reviews.filter(r=>r!==template))
  assert.equal(all(render(other).content).some(n=>n.textContent===file),false);
});

test('LC validates independent links, data centers and router assignments while keeping traffic unverified',()=>{
 assert.equal(linkRecord.mode,'verify-merge');
 assert.equal(linkRecord.proposalVerified,false);
 const [a,b]=lc.example.links;
 assert.match(review(lc).warnings.join(' '),/withdrawn.*primary/);
 blocked(lc,{provisioned:false},/provisioning/);
 blocked(lc,{sites:[a.site]},/data center/);
 blocked(lc,{links:[a]},/distinct healthy/);
 blocked(lc,{links:[a,{...b,router:a.router}]},/distinct router/);
 blocked(lc,{links:[a,{...b,healthy:false}]},/distinct healthy/);
 blocked(lc,{after:{preferred:b.name,fallback:b.name}},/distinct healthy/);
 assert.match(review(lc,{links:[a,{...b,site:a.site}]}).warnings.join(' '),/share a data center/);
 assert.throws(()=>review(lc,{links:[a,{...b,router:'239.0.0.1'}]}));
});
