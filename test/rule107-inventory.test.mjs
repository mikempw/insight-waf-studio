// Synthetic TMSH listings only. The shell receives a fixed stub for every read.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {rule107,ruleInventory,ruleUndo} from '../lib/rule107-inventory.mjs';
import {fixedRuleControls,fixedRulePlan} from '../lib/fixed-rule106.mjs';
import {previewDeclaration} from '../public/operation-exercise.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {remedyCases} from './remedy107.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const before='sys global-settings {\n    hostname private.invalid\n}\n';
const after='ltm rule Common/other {\nwhen HTTP_REQUEST { return }\n}\nltm profile dns Common/dns { }\n';
const base=before+after;
const root=rule107.merge.replace('/Common/','Common/');
const scoped=rule107.merge.replace('/Common/','');
const post=before+root+after;

test('both wizard aliases share one detached declaration and only its exact inverse',()=>{
 const {key,merge,undo}=rule107;
 assert.equal(key,'ltm rule /Common/qa_rule');
 assert.equal(merge,fixedRuleControls.detached);
 assert.equal(merge,remedyCases().declarations.find(([id])=>id==='rule-detached')[1]);
 for(const [module,task] of [['ltm','iRule'],['irules','Rule reference']]){
  const op=extendedOperation(module,task);
  assert.equal(previewDeclaration(op),merge);
  const plan=fixedRulePlan(op.compile(op),'sys provision ltm { level nominal }\nsys provision apm { level nominal }\n');
  assert.equal(plan.merge,merge);
  assert.equal(plan.undo,undo);
  assert.equal(plan.deploymentEnabled,false);
  assert.equal(ruleUndo(op.compile(op),undo),false);
 }
 assert.equal(ruleUndo(merge,undo),true);
 assert.throws(()=>{rule107.undo='delete ltm rule all'});
 for(const v of [undefined,null,merge+'\n',merge.replace('return','return 1'),merge+merge,
  merge.replace('Common/','Other/'),merge.replace('qa_rule','other'),fixedRuleControls.listener])
  assert.equal(ruleUndo(v,undo),false);
 for(const v of [null,undo+' ',undo+'\n',undo+'; quit',undo.replace('qa_rule','all'),undo.replace('/Common/','')])
  assert.equal(ruleUndo(merge,v),false);
 assert.equal(ruleUndo(merge,undo,undefined),false);
 assert.throws(()=>ruleInventory('other'));
 assert.doesNotMatch(ruleInventory(),/\b(?:create|modify|delete|submit|save|load|commit)\b/);
});

const literal=s=>"$'"+Buffer.from(s).toString('hex').replace(/../g,x=>'\\x'+x)+"'";
function run(rows){
 const fixture=[
  ruleInventory().replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c'),
  'tmsh(){',
  ' [[ $# == 3 && $1 == -q && $2 == -c ]] || return 80',
  ' case "$3" in',
  "  'cd /; list recursive') printf '%s' \"$root\"; return \"$root_status\" ;;",
  "  'cd /Common; list ltm rule qa_rule') printf '%s' \"$scoped\"; return \"$local_status\" ;;",
  '  *) return 81 ;;',
  ' esac',
  '}'
 ];
 for(const [i,[fn,want,full=post,local=scoped,original=base,extra='']] of rows.entries()){
  fixture.push('root='+literal(full)+' scoped='+literal(local)+' object='+literal(rule107.key)+
   ' running='+hash(original)+' root_status=0 local_status=0 '+extra,
   (want?'':'! ')+fn+' || exit '+(i+1));
 }
 const result=spawnSync(bash,['--noprofile','--norc'],{input:fixture.join('\n')+'\n',encoding:'utf8',
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},timeout:45000});
 assert.ifError(result.error);
 assert.equal(result.stdout+result.stderr,'');
 assert.equal(result.status,0,'projection case '+result.status);
}
test('preimage and restoration bind empty name, full bytes and successful reads',{skip},()=>{
 const rows=[['empty_objects',true,base],['empty_objects',false,post],
  ['empty_objects',false,base,scoped,base,'root_status=1'],
  ['empty_objects',false,base,scoped,base,'object=other'],
  ['empty_objects',false,base,scoped,base,'running=bad'],
  ['empty_objects',false,base,scoped,base+' '],
  ['empty_objects extra',false,base]];
 for(const other of [root,root.replace('qa_rule','QA_Rule'),root.replace('Common/','Other/'),
  'ltm virtual Common/other {\n    rules { Common/qa_rule }\n}\n',
  'sys folder Common/other {\n    description "qa_rule"\n}\n','unexpected\n','extra {\n',before]){
  rows.push(['empty_objects',false,base+other,scoped,base+other]);
 }
 rows.push(['empty_objects',false,'',scoped,'']);
 run(rows);
});

test('targeted and full reads agree on the one event, including wrapped return and literal sibling bytes',{skip},()=>{
 const rows=[];
 for(const body of ['    when HTTP_REQUEST { return }','when HTTP_REQUEST {\n    return\n}',
   '\n\twhen  HTTP_REQUEST {\n\treturn\n    }\n']){
  const full=post.replace('    when HTTP_REQUEST { return }',body);
  const local=scoped.replace('    when HTTP_REQUEST { return }',body);
  rows.push(['retained_object',true,full,local],['owned',true,full,local]);
 }
 rows.push(['owned',false,post,scoped.replace('    when','when')],
  ['retained_object',false,post,scoped,base,'local_status=1'],
  ['owned',false,post,scoped,base,'root_status=1'],
  ['owned',false,post,scoped,base,'local_status=1'],
  ['owned',false,post.replace('private','changed')],
  ['owned',false,post.replace('hostname ','hostname  ')],
  ['owned',false,post.replace(root,'')],['owned',false,post+root],
  ['owned',true,post.replace('Common/qa_rule','/Common/qa_rule')],
  ['owned',false,post+rule107.merge],
  ['owned',false,post.replace('Common/qa_rule','qa_rule')],
  ['owned',false,post.replace('Common/qa_rule','/Other/qa_rule')],
  ['owned',false,post.replace('Common/qa_rule','Common/QA_rule')]);
 for(const [left,right] of [['ltm rule Common/private {\n    set x "\n','"\n}\n'],
  ['ltm pool Common/test {\n','}\n']]){
  rows.push(['owned',false,left+root+right,scoped,left+right]);
 }
 run(rows);
});

test('recursive spelling applies to the target alone, including in large quoted and nested inventories',{skip},()=>{
 const left='security log profile "Common/Log all requests" { }\n'+
  'security bot-defense profile Common/test {\n    description "html\n'+
  'sys file ssl-key Common/decoy {\n}\nmarkup } with escaped \\" quote"\n}\n'+
  Array.from({length:750},(_,i)=>'sys db item-'+i+' {\n    value "sample"\n}\n').join('');
 const right='ltm profile client-ssl Common/client {\n    cert-key-chain {\n        default { }\n    }\n}\n'+after;
 const original=left+right;
 const rows=[['empty_objects',true,original,scoped,original]];
 for(const stanza of [root,rule107.merge]){
  const current=left+stanza+right;
  rows.push(['owned',true,current,scoped,original],
   ['owned',false,current.replace('Common/client','/Common/client'),scoped,original],
   ['owned',false,current.replace('item-749','item-750'),scoped,original],
   ['owned',false,current,stanza,original]);
 }
 run(rows);
});

test('unknown syntax, injected Tcl, partial output and extra properties cannot authorize removal',{skip},()=>{
 const rows=[];
 for(const bad of ['',root,scoped+scoped,scoped.slice(0,-1),scoped.replace('qa_rule','other'),
  scoped.replace('HTTP_REQUEST','CLIENT_ACCEPTED'),scoped.replace('when ','when\n'),
  scoped.replace('return','return 1'),scoped.replace('return','return; return'),
  scoped.replace('return','return\n    return'),scoped.replace('return','return # comment'),
  scoped.replace('when','description extra\n    when'),scoped.replace('return','\0return'),
  scoped.replace('return',' '.repeat(1024)+'return'),scoped+'Warning\n']){
  rows.push(['retained_object',false,post,bad]);
 }
 run(rows);
});
