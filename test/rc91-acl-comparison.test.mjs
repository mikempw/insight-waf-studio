import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';
import {pairedAcl} from '../public/rc91-acl.mjs';
import {aclMergeComparison} from '../public/rc91-acl-comparison.mjs';
import {aclmergeCases} from './rc91-aclmerge-cases.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import extended from '../public/rc91-extended-data.mjs';
import tmshData from '../public/rc91-acl-data.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sources=[...aclVectors(),...aclControlVectors()];
const cases=aclmergeCases();
const targets=new Map(cases.map(row=>[row.module.split('/')[1],row]));

test('the merge receipt binds both profiles to 17 different declarations and the original predictions',async()=>{
 const initial=read('./rc91-aclmerge-plan.json');
 assert.equal(sha(initial),'860369b3aa5660657ff3483d484ce00190ce5f9e6f456cb4c50bd573faaed974');
 const [plan]=JSON.parse(initial).results;
 const receipt=await readObservation('aclmerge');
 assert.equal(sha(read('./rc91-ve-matrix-aclmerge.json')),extended.receipts.aclmerge);
 assert.equal(plan.inputs,sha(JSON.stringify(cases.map(c=>c.sha256))));
 assert.equal(receipt.inputs,plan.inputs);
 assert.equal(plan.part,'aclmerge');
 assert.equal(targets.size,17);
 assert.equal(receipt.reports.length,2);
 assert.deepEqual(receipt.profiles.map(r=>r.modules),profiles);
 assert.equal(receipt.rollbackVerified,false);
 assert.equal(receipt.serviceRecoveryVerified,false);
 for(const row of plan.rows){
  assert.equal(row.forecast,'RRA???R?R????R???');
  assert.equal(row.strict,'R'.repeat(17));
 }
 for(const [id,{index}] of targets){
  const verdict=['address-block','isolated-address'].includes(id)?[1,'SYNTAX_REJECTED']:
   id==='literal-missing'?[1,'MCPD_REJECTED','01020036']:
   id.startsWith('absent-')?[1,'MCPD_REJECTED','01070712']:[0,'ACCEPTED'];
  for(const report of receipt.reports)assert.deepEqual(report[index],verdict,id);
 }
});

test('exact forward comparisons preserve the literal client, action, attachment, and listener',async()=>{
 const receipt=await readObservation('aclmerge');
 const totals={};
 for(const {id,commands} of sources){
  const source=commands.join('\n'),record=await pairedAcl(source);
  assert.equal(record.bucket,'?');
  assert.equal(record.alternative,null);
  const pair=await Promise.all(profiles.map(profile=>aclMergeComparison(source,profile)));
  assert.deepEqual(pair[0],pair[1]);
  const [comparison]=pair;
  if(!comparison)continue;
  assert.equal(record.transient,false,id);
  const target=targets.get(comparison.id);
  assert.ok(target,id);
  assert.ok(Object.isFrozen(comparison));
  assert.deepEqual(Object.keys(comparison).sort(),['advice','id','text']);
  assert.equal(comparison.text,target.text,id);
  for(const report of receipt.reports)assert.deepEqual(report[target.index],[0,'ACCEPTED'],id);
  const {text,advice}=comparison;
  assert.match(advice,/separate configuration merge/i);
  assert.match(advice,/does not validate the TMSH batch/i);
  assert.match(advice,/AFM provisioning, rollback and traffic/i);
  assert.ok(!text.includes('qa_absent'));
  const list=source.includes('create security firewall rule-list ');
  const policy=source.includes('create security firewall policy ')||id.startsWith('absent-');
  assert.equal(text.includes('security firewall rule-list /Common/qa_rules {'),list,id);
  assert.equal(text.includes('security firewall policy /Common/qa_guard {'),policy,id);
  assert.equal(text.includes('qa_filter { rule-list /Common/qa_rules }'),list&&policy,id);
  assert.equal(text.includes('source { addresses { 192.0.2.17 } }'),id!=='isolated-rule',id);
  if(source.includes('address-lists add')){
   assert.match(advice,/will not follow shared address list updates/i);
   assert.ok(!text.includes('/Common/qa_addr'));
  }
  if(source.includes('qa_absent'))assert.match(advice,/missing reference/i);
  if(id.startsWith('absent-'))assert.match(advice,/new policy that accepts TCP from 192\.0\.2\.17/i);
  else assert.equal(text.match(/action ([a-z-]+) /)?.[1],source.match(/action ([a-z-]+) /)?.[1],id);
  if(id==='isolated-rule')assert.match(advice,/without a source filter/i);
  const mode=source.match(/ fw-(staged|enforced)-policy /)?.[1];
  assert.equal(text.match(/ fw-(staged|enforced)-policy /)?.[1],mode,id);
  assert.equal(text.includes('ltm virtual '),Boolean(mode));
  if(mode){
   assert.ok(text.includes(' fw-'+mode+'-policy /Common/qa_guard '));
   assert.ok(text.includes('ltm node /Common/qa_backend_a { address 192.0.2.81 }'));
   assert.ok(text.includes('ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8080 '));
   assert.ok(text.includes('ltm virtual /Common/qa_vip { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/qa_origin '));
   assert.ok(text.includes('profiles { /Common/tcp { context all } /Common/http { context all } }'));
   assert.ok(advice.includes('remains '+mode));
  }
  totals[comparison.id]=(totals[comparison.id]??0)+1;
 }
 assert.deepEqual(totals,{
  'literal-rule':4,'literal-linked':4,'isolated-rule':1,'literal-policy':1,
  'literal-staged':5,'literal-enforced':5,'direct-staged':2,'direct-enforced':2,
  'staged-decisive':1,'enforced-decisive':1,'staged-drop':1,'enforced-drop':1
 });
});

test('no cross-format fallback for cleanup, edited syntax, custom inputs or other inventories',async()=>{
 for(const {commands} of sources){
  const text=commands.join('\n');
  if(commands.some(c=>c.startsWith('delete ')))assert.equal(await aclMergeComparison(text,profiles[0]),null);
  for(const edit of [text+' ',text+'\n',text.replaceAll('/Common/qa_','/Common/other_'),text+'\n'+commands[0]])
   assert.equal(await aclMergeComparison(edit,profiles[0]),null);
 }
 for(const {text} of cases)assert.equal(await aclMergeComparison(text,profiles[0]),null);
 for(const profile of ['afm,asm,ltm','ltm','asm,ltm ','__proto__',null,undefined,[],{}])
  assert.equal(await aclMergeComparison(sources[0].commands.join('\n'),profile),null);
 for(const text of ['',null,undefined,{},[],0,'x'.repeat(32769)])assert.equal(await aclMergeComparison(text,profiles[0]),null);
});

test('both recorded profiles and the exact TMSH binding are required at comparison time',async()=>{
 const source=sources.find(row=>row.id==='enforced-forward').commands.join('\n');
 const target=targets.get('literal-enforced');
 const [time,a,b]=extended.lookup[target.sha256];
 const compare=()=>aclMergeComparison(source,profiles[0]);
 assert.equal((await compare()).id,'literal-enforced');
 for(const [obj,key,value] of [
  [extended.receipts,'aclmerge','a'.repeat(64)],[extended.times,time,0],[extended,'validationOnly',false],
  [extended,'unchanged',false],[extended,'deploymentEnabled',true],[extended.baselines,1,'b'.repeat(64)],
  [extended.lookup[target.sha256],2,a],
  [extended.results[a],0,true],[extended.results[b],1,'MCPD_REJECTED'],[extended.results[b],2,['01020036']],
  [extended.results[a],3,'FAIL'],[extended.results[b],6,true],[tmshData.rows[sha(source)],2,'A']
 ]){
  const before=obj[key];
  assert.notDeepEqual(before,value);
  try{
   obj[key]=value;
   assert.equal(await compare(),null);
  }finally{obj[key]=before}
 }
 assert.equal((await compare()).id,'literal-enforced');
});
