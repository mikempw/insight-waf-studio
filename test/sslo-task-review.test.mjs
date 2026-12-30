import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {reviews} from '../public/sslo-task-review.mjs';
import {taskComparison} from '../public/task-comparison.mjs';
import {buildTriple} from '../public/rc91-triple-builder.mjs';
import {taskEvidence} from '../public/task-evidence.mjs';
import {groups} from './rc29-module-groups.mjs';

const read=name=>readFileSync(new URL('./'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const [topology,chain,policy]=reviews;
const clone=op=>JSON.parse(JSON.stringify(op.example));
function outcome(op,draft,status){
 const before=JSON.stringify(draft);
 const result=op.review(draft);
 assert.equal(JSON.stringify(draft),before);
 assert.equal(result.status,status);
 assert.equal(result.blockers.length>0,status==='BLOCK');
 for(const key of ['changes','warnings','blockers','restore']){
  assert.ok(Array.isArray(result[key])&&result[key].every(text=>typeof text==='string'&&text.length));
 }
 for(const key of ['deploymentEnabled','productionApproved','rollbackVerified','nativeVerified'])assert.equal(result[key],false);
 assert.doesNotMatch(JSON.stringify(result),/\b(?:PASS|VERIFIED|READY|ACCEPTED|tmsh)\b/);
 return result;
}

test('the only historical SSLO object in the paired triple controls is the nominal provisioning stanza',()=>{
 const stanza=groups.services.inputs.sslo+'\n';
 assert.equal(stanza,'sys provision sslo { level nominal }\n');
 const source=JSON.parse(read('ve-enabled'))[25];
 assert.deepEqual([source.sha256,source.module,source.version,source.build,source.mode,source.unchanged,source.status],
  [hash(stanza),'sslo','17.5.1.6','0.0.25','verify-merge',true,'ACCEPTED']);
 assert.deepEqual(source.provisioned,['asm','ltm','sslo']);
 const raw=read('rc91-ve-sslo-triples-repeat');
 assert.equal(hash(raw),'2dc7e4dba6ba48ff0cfffd537535ab15e52401b2af8e33ea857146809d6617bc');
 const receipt=JSON.parse(raw);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
  [true,true,false,false]);
 const proposals=Array.from({length:108},(_,i)=>buildTriple({index:Math.floor(i/2),variant:i%2?'control':'standard'}).proposal);
 assert.equal(hash(JSON.stringify(proposals.map(hash))),receipt.inputs);
 let count=0;
 for(const [i,text] of proposals.entries()){
  if(!text.includes(stanza))continue;
  count++;
  assert.doesNotMatch(text.replace(stanza,''),/sslo|provision/i);
  for(const report of receipt.reports)assert.equal(report[i][1]==='ACCEPTED',i%2===0);
 }
 assert.equal(count,18);
});

for(const op of reviews)test('SSLO '+op.task+' always needs review and checks restoration dependencies on both versions',()=>{
 const historical=taskEvidence(op.module,op.task);
 assert.equal(historical.scope,'related');
 assert.equal(historical.source,'ve-enabled #25');
 const plan=outcome(op,clone(op),'REVIEW');
 assert.ok(plan.warnings.includes(historical.summary));
 assert.ok(plan.changes.length&&plan.restore.length>=3);
 assert.match(plan.restore.join(' '),/original topology.*drift.*restored export/);
 for(const mutate of [
  d=>d.provisioning.ltm='none',d=>d.provisioning.sslo='unknown',d=>d.provisioning.sslo='minimum',
  d=>d.recovery.dependenciesPreserved=false,d=>d.recovery.originalExportAvailable=false,
  d=>d.after.name='/Common/different',d=>d.after=d.before,d=>d.build='0.0.26',d=>d.tmos='17.5.1.5',
  d=>Object.values(d.inventory)[0].push(Object.values(d.inventory)[0][0]),
  d=>Object.values(d.inventory)[0].splice(0)
 ]){
  const draft=clone(op);
  mutate(draft);
  outcome(op,draft,'BLOCK');
 }
 for(const mutate of [
  d=>d.productionApproved=true,d=>d.before=null,d=>d.after.name='/Other/unsupported',
  d=>d.after.name='/Common/a\nother',d=>d.inventory.secret='not-to-be-echoed',
  d=>d.recovery.originalExportAvailable='true',d=>d.after.unrecognized=true,
  d=>d.provisioning.ltm=true,d=>Object.values(d.inventory)[0].push(...Array(33).fill('/Common/foo'))
 ]){
  const draft=clone(op);
  mutate(draft);
  assert.throws(()=>op.review(draft),error=>!error.message.includes('not-to-be-echoed'));
 }
 assert.throws(()=>op.review(null));
 assert.throws(()=>op.review(JSON.stringify(clone(op))));
});

test('topology requires the original policy as well as the proposed one and distinct VLANs',()=>{
 const draft=clone(topology);
 draft.inventory.securityPolicies.shift();
 const result=outcome(topology,draft,'BLOCK');
 assert.match(result.blockers.join(' '),/Original configuration.*\/Common\/current/);
 assert.match(result.restore.join(' '),/\/Common\/current/);
 const loop=clone(topology);
 loop.after.serverVlan=loop.after.clientVlan;
 assert.match(outcome(topology,loop,'BLOCK').blockers.join(' '),/distinct client and server/);
});

test('chain review preserves traversal order and warns about bypass on service failure',()=>{
 const draft=clone(chain);
 draft.before.services=[...draft.after.services].reverse();
 draft.after.onFailure='bypass';
 const result=outcome(chain,draft,'REVIEW');
 assert.equal(result.changes.length,2);
 assert.match(result.restore.join(' '),/inspect_b → \/Common\/inspect_a/);
 assert.match(result.warnings.join(' '),/skip inspection/);
 draft.after.services.push(draft.after.services[0]);
 outcome(chain,draft,'BLOCK');
 draft.after.services=[];
 assert.throws(()=>chain.review(draft));
});

test('security policy binds inspect actions to known chains and distinguishes scoped from catch-all bypass',()=>{
 const draft=clone(policy),rule=draft.after.rules[0];
 rule.chain='/Common/missing';
 outcome(policy,draft,'BLOCK');
 rule.action='bypass';
 assert.throws(()=>policy.review(draft));
 rule.chain=null;
 assert.match(outcome(policy,draft,'REVIEW').warnings.join(' '),/exception for app.example.invalid/);
 draft.after.defaultAction='bypass';
 outcome(policy,draft,'BLOCK');
 draft.after.defaultAction='block';
 draft.after.rules.push({...rule,action:'block'});
 outcome(policy,draft,'BLOCK');
 for(const host of ['*','*.invalid','bad..invalid','app:443','https://app.invalid','app-.invalid']){
  rule.host=host;
  assert.throws(()=>policy.review(draft));
 }
});

test('policy review explains when a removed host inherits the default or an explicit block replaces inspection',()=>{
 for(const prior of ['inspect','bypass']){
  const draft=clone(policy);
  if(prior==='bypass')Object.assign(draft.before.rules[0],{action:prior,chain:null});
  draft.after.rules[0].host='replacement.example.invalid';
  const removed=outcome(policy,draft,'REVIEW');
  assert.match(removed.warnings.join(' '),/app\.example\.invalid.*default block/);
  assert.match(removed.restore.join(' '),new RegExp('app\\.example\\.invalid '+prior));
  draft.after.rules.push({host:'app.example.invalid',action:'block',chain:null});
  const explicit=outcome(policy,draft,'REVIEW');
  assert.match(explicit.warnings.join(' '),/app\.example\.invalid.*explicit block/);
  assert.doesNotMatch(explicit.warnings.join(' '),/app\.example\.invalid.*default block/);
 }
});

test('policy review distinguishes lost inspection from a chain change or redundant block',()=>{
 const draft=clone(policy);
 assert.doesNotMatch(outcome(policy,draft,'REVIEW').warnings.join(' '),/app\.example\.invalid/);
 draft.after.rules[0].host='replacement.example.invalid';
 draft.after.defaultAction='bypass';
 const missing=outcome(policy,draft,'BLOCK');
 assert.match(missing.warnings.join(' '),/app\.example\.invalid.*default bypass/);
 draft.after.defaultAction='block';
 Object.assign(draft.before.rules[0],{action:'block',chain:null});
 assert.doesNotMatch(outcome(policy,draft,'REVIEW').warnings.join(' '),/app\.example\.invalid/);
});

test('the comparison form shows effective host changes and clears them on edit',()=>{
 const el=(tag,textContent='')=>({tag,textContent,children:[],setAttribute(){},
  append(...items){this.children.push(...items)},replaceChildren(...items){this.children=items}});
 const content=el('main'),visit=node=>[node,...node.children.flatMap(visit)];
 taskComparison({module:'sslo',task:policy.task,content,el,drafts:new Map()});
 const input=visit(content).find(n=>n.tag==='textarea');
 const compare=visit(content).find(n=>n.textContent==='Compare settings');
 const text=()=>visit(content).map(n=>n.textContent).join(' ');
 const draft=JSON.parse(input.value);
 draft.after.rules[0].host='new.example.invalid';
 input.value=JSON.stringify(draft);
 input.oninput();
 compare.onclick();
 assert.match(text(),/app\.example\.invalid would move from inspect to default block/);
 assert.match(text(),/MCPD acceptance and rollback remain unverified/);
 draft.after.rules.push(...draft.before.rules);
 input.value=JSON.stringify(draft);
 input.oninput();
 assert.doesNotMatch(text(),/default block/);
 compare.onclick();
 assert.doesNotMatch(text(),/would move/);
});
