// Local evidence comparison and synthetic guards. No remote process.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {diagnosticVectors,diagnosticScope,diagnosticProgram,diagnosticResults} from './module106-diagnostics.mjs';
import {vectors} from './extended106-trial.mjs';
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import recovery from './rc46-recovery.json' with {type:'json'};
import {mergeExamples} from '../public/merge-examples.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const ref={name:'F5BIGIP1',disposableCopy:true,modules:'afm,asm,avr,gtm,ltm',target:sha('target'),boot:sha('boot'),
 config:sha('config'),point:sha('point'),saved:sha('saved'),running:sha('running')};
const scopes={
 cache:['886eaaa9c17585043b0307c6312815d486a4d69755e855bc4f0c70d724d60842','a55c38239199e4247d5e6d447008a8b9eaeb820b73c4b36672c3d6a39d1705e9'],
 resolver:['68193f6c4174fd32e1b44703797b839da7659545dbb5cf132890f8e50a3c6328','106c8fdf1013bb67faa21526fb8d2c0f54ed3fb968cb7ef818bde1eebd291a61'],
 app:['3dc63ed7651ad36eb7676b15156e4025fcd37c15c21248d79836d89829353588','fae6bbb9e4f29a672a57324c8b6d59135411b6d1115dd6ad0e4d83bc4ede044e']
};
for(const [family,[empty,retained]] of Object.entries(scopes)){
 test(family+' has clean creates and rejected combined transactions on both original profiles',()=>{
  const [group,receipt]=family==='app'?['corrections',corrections]:['initial',initial];
  const original=vectors(group);
  assert.equal(sha(JSON.stringify(original)),receipt.scope);
  const [,create,remove]=original.find(([id])=>id===family);
  assert.deepEqual(receipt.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  for(const r of receipt.results){
   assert.deepEqual([r.version,r.build,r.validationOnly,r.status,r.productionApproved],
    ['17.5.1.6','0.0.25',true,'DISCARDED',false]);
   assert.deepEqual(r.checks.find(c=>c.id===family),{id:family,forward:'CLEAN',combined:'REJECTED 01020036:3'});
  }
  const old=diagnosticVectors(family,'empty');
  const bare=s=>s.replace('/Common/','');
  assert.deepEqual(old.map(r=>r.commands),[[remove],[bare(remove)],[create],[bare(create)],
   [create,remove],[create,bare(remove)],[bare(create),remove],[bare(create),bare(remove)]]);
  assert.deepEqual(diagnosticVectors(family,'retained').map(c=>c.commands),[[remove],[bare(remove)]]);
  old[0].commands.push('other');
  assert.equal(diagnosticScope(family,'empty'),empty);
  assert.equal(diagnosticScope(family,'retained'),retained);
 });
}
test('the earlier app recovery record is a different operation and provisioning scope',()=>{
 const app=mergeExamples.find(x=>x.tasks.includes('app/Application service'));
 assert.equal(app.text,'sys application service /Common/qa_app { template none }\n');
 assert.equal(app.sha256,sha(app.text));
 assert.deepEqual(recovery.filter(([id])=>id.endsWith(app.sha256)),[
  ['17.5.1.6/0.0.25/asm,ltm/'+app.sha256,'live',1]]);
 assert.notEqual(sha(diagnosticVectors('app','empty')[4].commands.join('\n')),app.sha256);
});
test('scope guard excludes original targets, unrecognized cases and changed profile or snapshot identity',()=>{
 for(const key of Object.keys(ref))assert.throws(()=>diagnosticProgram({...ref,[key]:undefined},'app','empty'));
 for(const patch of [{modules:'asm,ltm'},{name:'other'},{disposableCopy:false},{boot:ref.boot+'; quit'}])
  assert.throws(()=>diagnosticProgram({...ref,...patch},'resolver','empty'));
 for(const id of ['__proto__','cache; quit',null,'other'])assert.throws(()=>diagnosticProgram(ref,id,'empty'));
 assert.throws(()=>diagnosticProgram(ref,'app','empty','extra'));
 assert.throws(()=>diagnosticVectors('cache','created'));
 assert.throws(()=>diagnosticScope('cache','empty','extra'));
});
test('redacted results require exact ordered findings and never promote a clean probe',()=>{
 const rows=diagnosticVectors('cache','empty');
 const outcomes=['REJECTED 01020036:3','STAGE','INCONCLUSIVE','CLEAN'];
 const lines=rows.map(({id},i)=>id+'|'+outcomes[i%4]).concat('UNCHANGED');
 const result=diagnosticResults('cache','empty',lines,0);
 assert.deepEqual(result.checks.map(c=>c.result),[...outcomes,...outcomes]);
 for(const key of ['productionApproved','rollbackVerified','deploymentEnabled'])assert.equal(result[key],false);
 for(const bad of [lines.slice(1),lines.slice(0,-1),lines.toReversed(),[...lines,'extra'],
  lines.with(1,lines[0]),lines.with(0,lines[0]+'|extra'),lines.with(0,lines[0].replace(':3',':2'))])
  assert.throws(()=>diagnosticResults('cache','empty',bad,0));
 assert.throws(()=>diagnosticResults('cache','empty',lines,1));
 assert.throws(()=>diagnosticResults('cache','retained',lines,0));
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
test('the generated script retains the pinned /Common PTY, explicit discard and no commit path',{skip},()=>{
 for(const family of Object.keys(scopes))for(const state of ['empty','retained']){
  const script=diagnosticProgram(ref,family,state);
  assert.ok(script.includes('\\(/Common\\)'));
  assert.match(script,/submit cli transaction validate-only/);
  assert.match(script,/send_line 'delete cli transaction'/);
  assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|\bcommit\b|\b(?:save|load) sys config|probe_pair/);
  assert.equal(script.match(/^diagnose /gm)?.length,state==='empty'?8:2);
  const check=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',timeout:10000});
  assert.ifError(check.error);
  assert.equal(check.status,0,check.stderr);
 }
});

// Only the final check loop is exercised with local fake inventory, guard,
// and discard functions. The transport, lock and PTY are never run.
function simulate(state,body,flags={}){
 const script=diagnosticProgram(ref,'app',state);
 const at=script.indexOf('\nexpected_object=');
 assert.ok(at>0);
 const loop=script.slice(at);
 assert.doesNotMatch(loop,/ssh|send_line|flock|submit cli transaction|\/bin\/script/);
 const permits=diagnosticVectors('app',state).map(({id})=>'CHECK '+id).join('\n')+'\n';
 const stub=`
 set -o pipefail
 exec 3<&0 </dev/null
 tmsh(){
  [[ $# = 3 && $1 = -q && $2 = -c && $3 = 'cd /Common; list sys application service' ]] || return 96
  printf '%s' "$listing"
  [[ $fault != read ]]
 }
 unchanged(){ [[ $fault != drift ]]; }
 discard(){ echo 'CLEAN'; }
 `;
 const result=spawnSync(bash,['--noprofile','--norc','-c',stub+loop],{encoding:'utf8',timeout:20000,windowsHide:true,
  input:flags.reject?'NO\n':permits,env:{...process.env,listing:body,fault:flags.fault??''}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result;
}
test('post-image deletes require an independently present exact object and fresh guard',{skip},()=>{
 const object='sys application service qa_app {\n    template none\n}\n';
 const result=simulate('retained',object);
 assert.equal(result.status,0);
 const record=diagnosticResults('app','retained',result.stdout.trimEnd().split('\n'),0);
 assert.equal(record.rollbackVerified,false);
 for(const args of [['retained',''],['retained',object+object],['retained',object.replace('none','other')],
  ['retained',object,{fault:'drift'}],['retained',object,{fault:'read'}],['retained',object,{reject:true}],['empty',object]]){
  const r=simulate(...args);
  assert.notEqual(r.status,0);
  assert.equal(r.stdout,'');
 }
});
