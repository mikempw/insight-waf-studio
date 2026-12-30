// All shell checks below use a local fake terminal. No TMSH is started.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {iruleScope,iruleVectors} from './irule106-diagnostics.mjs';
import {stageDiagnostics,stageVectors,stageScope} from './stage106-cases.mjs';
import {stageProgram,vectors} from './extended106-trial.mjs';
import {aclScript} from './rc91-protocol-trial.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';
import {fixedRuleControls,fixedRulePlan} from '../lib/fixed-rule106.mjs';
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import recovery from './rc46-recovery.json' with {type:'json'};

const sha=text=>createHash('sha256').update(text).digest('hex');
const rows=iruleVectors();
test('both original trials stopped during staging before MCPD validation',()=>{
 for(const [group,receipt,i] of [['initial',initial,0],['corrections',corrections,1]]){
  const id=rows[i][0],original=vectors(group);
  assert.equal(sha(JSON.stringify(original)),receipt.scope);
  assert.deepEqual(original.find(([name])=>name===id),rows[i]);
  assert.deepEqual(receipt.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  for(const report of receipt.results){
   assert.deepEqual([report.version,report.build,report.validationOnly],['17.5.1.6','0.0.25',true]);
   assert.deepEqual(report.checks.filter(c=>c.id===id),[{id,forward:'STAGE',combined:'SKIPPED'}]);
  }
 }
 // STAGE also covers an echo or prompt mismatch. No exact cause was recorded.
 assert.match(validatedProbe(),/send_line "\$cmd" && read_prompt && .*echo STAGE; exit 1;/);
});

test('all four fixtures preserve the detached declaration and delete only the new rule',()=>{
 const digest=sha(fixedRuleControls.detached);
 assert.deepEqual(recovery.filter(([id])=>id.endsWith(digest)),[['17.5.1.6/0.0.25/asm,ltm/'+digest,'live',1]]);
 const base='sys provision ltm { level nominal }\nsys provision asm { level nominal }\n';
 const plan=fixedRulePlan(rows[0][1],base);
 assert.equal(plan.mergeHash,digest);
 assert.equal(plan.undo,'delete ltm rule /Common/qa_rule');
 assert.equal(plan.rollbackVerified,false);
 assert.equal(plan.deploymentEnabled,false);
 assert.throws(()=>fixedRulePlan(rows[0][1],base+fixedRuleControls.detached));
 assert.deepEqual(rows.map(([id])=>id),['irule','irule-body','irule-compact','irule-quoted']);
 const body='when HTTP_REQUEST { return }';
 const formats=['{ '+body+' }',body,'{'+body+'}','"'+body+'"'];
 for(const [i,[,create,remove]] of rows.entries()){
  assert.equal(create,'create ltm rule /Common/qa_rule '+formats[i]);
  assert.equal(remove,plan.undo);
  if(i)assert.throws(()=>fixedRulePlan(create,base));
 }
 assert.throws(()=>iruleVectors('rule'));
 assert.throws(()=>iruleScope('extra'));
 assert.throws(()=>{rows[0][1]='other'});
 assert.throws(()=>rows.pop());
 assert.equal(iruleScope(),'63f3ad84fa3b78228f9c101086e0acbb8bebb0327e73f71010e75cd871fa50c1');
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
test('mock PTY keeps quotes literal, discards partial stages, and classifies only submit failures as MCPD verdicts',{skip},()=>{
 const source=aclScript();
 assert.equal(sha(source),'dffae29e09796be2bf85a8559541fdb9a0abf0abd22c32e760cb0d39b5f33980');
 const probe=source.slice(source.indexOf('interactive_check()'),source.indexOf('# This diagnostic'))
   .replace(/coproc LAB \{ [^\n]+/,'coproc LAB { fake; }');
 assert.doesNotMatch(probe,/\/bin\/script|tmsh -q|submit cli transaction(?! validate-only)/);
 const fake=String.raw`
sleep(){ :; }
fake(){
 local p='user@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' cmd reply message queued=0
 printf '%s# ' "$p"
 while IFS= read -r cmd; do
  printf '%s\r\n' "$cmd"
  message=''
  case "$cmd" in
   'create cli transaction') ;;
   "$forward"|"$inverse")
    if [[ "$fault" = first && "$cmd" = "$forward" ]]; then
     message='Syntax Error: example'
    elif [[ "$fault" = second && "$cmd" = "$inverse" ]]; then
     message='01020036:3: stage only'
    else
     [[ "$fault" != first ]] || return 1
     message=$'Command added to the current transaction\r\n'
     queued=1
    fi ;;
   'submit cli transaction validate-only')
    [[ "$fault" != first && "$fault" != second ]] || return 1
    if [[ "$fault" = reject ]]; then message='01020036:3: validation only'; fi ;;
   'delete cli transaction')
    if (( queued )); then
     printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
     IFS= read -r -N 1 reply && [[ "$reply" = y ]] || return 1
     printf 'y\r\n'
    fi
    printf '%s# ' "$p"; continue ;;
   quit) return 0 ;;
   *) return 1 ;;
  esac
  printf '%s[batch mode]%s# ' "$message" "$p"
 done
 return 1
}
`;
 const tests=rows.map(([,create,remove])=>
  "forward='"+create+"'\ninverse='"+remove+"'\n"+
  'for fault in first second reject clean; do interactive_check "$forward" "$inverse" || exit 1; done');
 const run=spawnSync(bash,['--noprofile','--norc'],{input:[fake,probe,...tests].join('\n'),encoding:'utf8',timeout:20000});
 assert.equal(run.status,0,run.stderr+run.stdout);
 assert.deepEqual(run.stdout.trim().split(/\r?\n/),rows.flatMap(()=>['DETAIL 1 SYNTAX','DETAIL 2 UNKNOWN','REJECTED 01020036:3','CLEAN']));
 const updated=stageDiagnostics(validatedProbe());
 const classified=updated.slice(updated.indexOf('interactive_check()'),updated.indexOf('# This diagnostic'))
  .replace(/coproc LAB \{ [^\n]+/,'coproc LAB { fake; }');
 assert.doesNotMatch(classified,/\/bin\/script|tmsh -q|submit cli transaction(?! validate-only)/);
 const repeated=spawnSync(bash,['--noprofile','--norc'],{input:[fake,classified,...tests].join('\n'),encoding:'utf8',timeout:20000});
 assert.equal(repeated.status,0,repeated.stderr+repeated.stdout);
 assert.deepEqual(repeated.stdout.trim().split(/\r?\n/),rows.flatMap(()=>['STAGE_SYNTAX','STAGE_OTHER','REJECTED 01020036:3','CLEAN']));
 const categories=[
  ['Warning: private 01020036:3: warning','WARNING'],['not licensed','UNAVAILABLE'],
  ['Syntax Error','SYNTAX'],['not supported','UNSUPPORTED'],['Tcl text','SCRIPT'],
  ['Error','ERROR'],['failed','FAILURE'],['private','OTHER'],['   ','WHITESPACE']
 ];
 const prompt=fake.replace("if [[ \"$fault\" = reject ]]; then message='01020036:3: validation only'; fi",'message=$example');
 assert.notEqual(prompt,fake);
 const [,f,u]=rows.at(-1);
 const examples=categories.map(([msg])=>"example='"+msg+"'\ninteractive_check \"$forward\" || exit 1");
 const diagnostic=spawnSync(bash,['--noprofile','--norc'],{
  input:[prompt,classified,"forward='"+f+"'","inverse='"+u+"'",...examples].join('\n'),encoding:'utf8',timeout:20000});
 assert.equal(diagnostic.status,0,diagnostic.stderr);
 assert.deepEqual(diagnostic.stdout.trim().split(/\r?\n/),categories.map(([,id])=>'SUBMIT_'+id));
});

test('staging diagnostics only probe the pinned fixed cases on the original profiles',()=>{
 const digest=sha('fixed');
 const ref={boot:digest,running:digest,saved:digest,modules:'apm,ltm'};
 const script=stageProgram(ref);
 assert.equal(stageScope(),'7d5ed4f5ae4c54cc4485675dd59547197af25f7b60991e97d99e60b022be037e');
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('probe_pair ')),stageVectors().map(
  ([id,f,u])=>"probe_pair "+id+" '"+f+"' '"+u+"'"));
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|commit_priority|save sys config/);
 assert.throws(()=>stageProgram(ref,rows));
 assert.throws(()=>stageProgram({...ref,modules:'ltm'}));
 assert.throws(()=>stageProgram({...ref,disposableCopy:true}));
});

test('the paired staging receipt binds each fixed command, all refusals and the two discarded clean pairs',async()=>{
 const {readFileSync}=await import('node:fs');
 const raw=readFileSync(new URL('../evidence/stage-106-controls.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'a3c14da71ec9564f5acd4e9c0e0bcf3b8e76d3b76da3d3655b02d03b5bd12c29');
 const record=JSON.parse(raw);
 assert.equal(record.scope,stageScope());
 assert.equal(record.managementRestored,true);
 assert.equal(record.baselineMatched,true);
 const profiles=['asm,ltm','apm,ltm'];
 assert.equal(record.results.length,profiles.length);
 for(const [i,modules] of profiles.entries()){
  const checks=stageVectors().map(([id])=>{
   let forward='STAGE_SYNTAX_UNEXPECTED';
   if(id==='irule-quoted'||id==='template')forward='INCONCLUSIVE';
   if(id===(i?'url-filter':'bot-strict'))forward='CLEAN';
   if(i&&id==='access-ldap')forward='STAGE_SYNTAX';
   if(i&&id.startsWith('per-request'))forward='STAGE_SYNTAX_INVALID';
   return {id,forward,combined:forward==='CLEAN'?'CLEAN':'SKIPPED'};
  });
  assert.deepEqual(record.results[i],{result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',
   build:'0.0.25',modules,validationOnly:true,productionApproved:false,cleanup:true,checks});
 }
});
