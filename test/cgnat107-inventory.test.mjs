// Only the two verify-merge verdicts below come from real VEs. All pool
// listings, mode queries, profile data and rollback states are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {cgnat107,cgnatUndo,cgnatInventory} from '../lib/cgnat107-inventory.mjs';
import {remedyCases,remedyScope} from './remedy107.mjs';
import {previewDeclaration} from '../public/operation-exercise.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const declarations=new Map(remedyCases().declarations);
const record=JSON.parse(readFileSync(new URL('../evidence/remedy-107-exact.json',import.meta.url)));
const tasks=[['lsn','LSN pool','lsn-merge'],['napt','Translation settings','napt-original']];
test('alternative CGNAT declarations bind exact wizard bytes and the same detached removal target',()=>{
 assert.equal(record.scope,remedyScope());
 assert.deepEqual(record.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const [family,task,id] of tasks){
  const form=cgnat107(family);
  const op=extendedOperation('cgnat',task);
  assert.ok(Object.isFrozen(form));
  assert.equal(form.key,'ltm lsn-pool /Common/qa_lsn');
  assert.equal(form.merge,declarations.get(id));
  assert.equal(form.merge,previewDeclaration(op));
  for(const result of record.results){
   assert.equal(result.validationOnly,true);
   assert.equal(result.status,'DISCARDED');
   assert.equal(result.checks.find(x=>x.id===id).merge,'ACCEPTED');
   assert.equal(result.checks.find(x=>x.id==='napt-range').merge,'INCONCLUSIVE');
  }
  assert.equal(form.undo,'delete '+form.key);
  assert.equal(cgnatUndo(family,form.merge,form.undo),true);
  for(const other of [op.compile(op),declarations.get('napt-range'),form.merge.trimEnd(),form.merge+form.merge,
   form.merge.replace('/28','/27'),cgnat107(family==='napt'?'lsn':'napt').merge])
   assert.equal(cgnatUndo(family,other,form.undo),false);
  for(const undo of [form.undo+' ',form.undo+'\n',form.undo.replace('qa_lsn','all'),'delete ltm lsn-pool all'])
   assert.equal(cgnatUndo(family,form.merge,undo),false);
  assert.equal(cgnatUndo(family,form.merge,form.undo,undefined),false);
  assert.doesNotMatch(cgnatInventory(family),/\b(create|modify|delete|submit|save|load|commit)\b/);
 }
 for(const unknown of ['LSN','napt-original','napt ','toString',null,{},['lsn']]){
  assert.throws(()=>cgnat107(unknown),/CGNAT_107_SCOPE/);
  assert.throws(()=>cgnatInventory(unknown),/CGNAT_107_SCOPE/);
  assert.equal(cgnatUndo(unknown,null,null),false);
 }
 assert.throws(()=>cgnatInventory('napt',{}));
});

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const prefix='sys global-settings {\n    hostname local.invalid\n}\n';
const suffix='ltm rule Common/other {\nwhen HTTP_REQUEST { return }\n}\n'+
 'security log profile "Common/Log all requests" { }\n';
const base=prefix+suffix;
const levels='sys provision ltm {\n    level nominal\n}\nsys provision cgnat {\n    level nominal\n}\nsys provision pem {\n    level none\n}\n';
const members='    egress-interfaces-disabled\n    members {\n        192.0.2.0/28\n    }\n';
const napt='    client-connection-limit 100\n'+members+'    translation-port-range 4000-5000\n';
const mode='ltm lsn-pool qa_lsn {\n    mode napt\n}\n';
const local=fields=>'ltm lsn-pool qa_lsn {\n'+fields+'}\n';
const root=fields=>local(fields).replace('qa_lsn','Common/qa_lsn');
const post=fields=>prefix+root(fields)+suffix;
const literal=s=>"$'"+Buffer.from(s).toString('hex').replace(/../g,x=>'\\x'+x)+"'";

function run(family,rows){
 const form=cgnat107(family);
 const fields=family==='lsn'?members:napt;
 const input=[
  cgnatInventory(family).replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c'),
  'tmsh(){',
  ' [[ $# = 3 && $1 = -q && $2 = -c ]] || return 80',
  ' local field',
  ' case "$3" in',
  "  'cd /; list recursive') field=everything ;;",
  "  'cd /; list ltm lsn-pool recursive') field=namespace ;;",
  "  'cd /Common; list ltm lsn-pool qa_lsn mode') field=mode ;;",
  "  'cd /Common; list ltm lsn-pool qa_lsn') field=listing ;;",
  "  'list sys provision level') field=levels ;;",
  '  *) return 81 ;;',
  ' esac',
  ' printf "%s" "${!field}"',
  ' [[ "$field" != "$fault" ]]',
  '}'
 ];
 for(const [i,[fn,pass,patch={}]] of rows.entries()){
  const empty=fn==='empty_objects';
  const vars={full:empty?base:post(fields),namespace:empty?'':root(fields),mode,listing:local(fields),
   running:hash(base),object:form.key,levels,fault:'',...patch};
  input.push(Object.entries(vars).map(([name,val])=>(name==='full'?'everything':name)+'='+literal(val)).join(' '),
   (pass?'':'! ')+fn+' || exit '+(i+1));
 }
 const result=spawnSync(bash,['--noprofile','--norc'],{input:input.join('\n')+'\n',encoding:'utf8',
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},timeout:60000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.stdout+result.stderr,'');
 assert.equal(result.status,0,'fixture '+family+' #'+result.status);
}

// Run the parser cases in one Python process per family. The separate
// Bash tests below still exercise the actual query and pipeline guards.
function projections(family,rows){
 const code=cgnatInventory(family).split("/usr/bin/python -E -S -B -c '")[1].split("'")[0];
 const runner=String.raw`
import io,json,sys
suite=json.load(sys.stdin)
code=compile(suite["code"],"projection","exec")
for index,(view,data,digest,expected) in enumerate(suite["rows"]):
 sys.stdin=io.BytesIO(data.encode())
 sys.stdout=io.StringIO()
 sys.argv=["projection",suite["family"],view,digest]
 try:
  exec(code,{})
  status=0
 except SystemExit as error:
  status=error.code
 assert status==(1 if expected is False else 0),(view,index,status)
 assert sys.stdout.getvalue()==(expected or ""),(view,index)
`;
 const result=spawnSync(win?'python':'python3',['-E','-S','-B','-c',runner],{
  input:JSON.stringify({code,family,rows:rows.map(([view,data,expected=false,baseline=base])=>[view,data,hash(baseline),expected])}),
  encoding:'utf8',timeout:15000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
}

test('empty namespace, nominal modules and byte-identical baseline required before creation and after undo',{skip},()=>{
 const rows=[['before',base,''],['levels',levels,''],['empty','',''],['empty','\n'],['empty',root(members)],
  ['empty','Warning\n'],['before',post(members)],['before',base.replace('local','changed')],['before','',false,'']];
 for(const bad of [levels.replace('cgnat','asm'),levels.replace('ltm','asm'),levels.replaceAll('nominal','minimum'),levels+levels])
  rows.push(['levels',bad]);
 for(const sibling of [root(members),root(members).replace('Common/qa_lsn','Other/spare'),
  'ltm virtual Common/test {\n    source-address-translation { pool Common/QA_LSN }\n}\n',
  'ltm rule Common/use {\nwhen CLIENT_ACCEPTED { LSN::pool $name }\n}\n',
  'net self Common/other {\n    address 192.0.2.15%0/28\n}\n',prefix,'Warning\n']){
  rows.push(['before',base+sibling,false,base+sibling]);
 }
 projections('lsn',rows);
 run('lsn',[['empty_objects',true],...[{fault:'levels'},{fault:'namespace'},{fault:'everything'},
  {namespace:root(members)},{running:'x'},{object:'other'}].map(patch=>['empty_objects',false,patch])]);
});

for(const [family] of tasks){
 const body=family==='lsn'?members:napt;
 const other=family==='lsn'?napt:members;
 test(family+' ownership binds the target, namespace, effective mode and complete recursive remainder',{skip},()=>{
  const explicit='    mode napt\n'+body.replace('4000-5000','4000:5000');
  const rows=[['mode',mode,''],['mode',mode.replace('napt','dnat')],['mode',''],['mode',mode+mode],
   ['namespace',root(body)+root(body)],['namespace',root(other)],
   ['owned',post(body).replace('Common/qa_lsn','/Common/qa_lsn'),hash(body)]];
  for(const fields of [body,explicit])
   rows.push(['owned',post(fields),hash(fields)],['local',local(fields),hash(fields)],['namespace',root(fields),hash(fields)]);
  for(const bad of [local(other),local(body+body),local(body+'    description changed\n'),
   local(body.replace('    egress-interfaces-disabled\n','')),
   local(body.replace('egress-interfaces-disabled','egress-interfaces-enabled')),
   local(body+'    egress-interfaces-disabled\n'),
   root(body),local(body).slice(0,-1),local(body.replace('/28','/29')),
   local(body.replace('/28','/28 192.0.2.16/28')),local(body+'    mode dnat\n')])
   rows.push(['local',bad]);
  for(const bad of [post(body).replace('local.invalid','other.invalid'),post(body).replace('hostname ','hostname  '),
   post(body).replace('Common/qa_lsn','Other/qa_lsn'),base,post(body)+root(body)])
   rows.push(['owned',bad]);
  if(family==='napt')for(const bad of [body.replace('100','101'),body.replace('4000-','4001-'),
   body.replace('5000','65536'),body.replace('4000-5000','5000-4000')])
   rows.push(['local',local(bad)]);
  projections(family,rows);
  run(family,[['retained_object',true],['owned',true],
   ['owned',false,{listing:local(body.replace('    members','  members'))}],
   ...(family==='lsn'?['levels','namespace','listing','everything','mode'].map(fault=>['owned',false,{fault}]):[])]);
 });
}
