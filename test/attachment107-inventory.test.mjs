// Synthetic TMSH only. Neither the setup nor a device session runs here.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {attachmentInventory} from './attachment107-inventory.mjs';
import {rule107} from '../lib/rule107-inventory.mjs';
import {priority} from './rc32-live.mjs';
import {operations} from '../public/ltm-operations.mjs';

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const python=win?'python':'python3';
const hash=s=>createHash('sha256').update(s).digest('hex');
const anchor='2026-12-01:11:10:09';
const later='2026-12-01:11:10:27';
const restored='2026-12-01:11:12:33';
const rule=rule107.merge.replace('/Common/','Common/');
const provision='sys provision ltm {\n    level nominal\n}\n';
const pool='ltm pool Common/qa_origin {\n    monitor Common/http\n}\n';
const attach='    rules {\n        Common/qa_rule\n    }\n';
const lead=provision+pool+rule;
const tail='security log profile "Common/Log all requests" { }\n';
const time='    last-modified-time '+anchor+'\n';
const vip=[ 'ltm virtual Common/qa_vip {',
 '    creation-time 2026-12-01:11:10:00',
 '    destination Common/198.18.77.3:http',
 '    ip-protocol tcp',
 '    last-modified-time '+anchor,
 '    mask 255.255.255.255',
 '    pool Common/qa_origin',
 '    profiles {',
 '        Common/http { }',
 '        Common/tcp { }',
 '    }',
 '    source 198.18.77.0/29',
 '    serverssl-use-sni disabled',
 '    source-address-translation {',
 '        type automap',
 '    }',
 '    vlans {',
 '        Common/qa_client',
 '    }',
 '    vlans-enabled',
 '    vs-index 12',
 '}',''].join('\n');
const before=lead+vip+tail;
const post=before.replace('    source ',attach+'    source ').replace(anchor,later);
const after=before.replace(anchor,restored);
const local=data=>data.replaceAll('Common/','');
const listing=full=>local(full.slice(lead.length,-tail.length));
const program=attachmentInventory();

test('the attachment guard matches the fixed rule and isolated HTTP/TCP service, with bounded reads only',()=>{
 assert.throws(()=>attachmentInventory({}),/ATTACHMENT_107_SCOPE/);
 assert.ok(priority.at(-1).includes('destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin'));
 assert.ok(priority.at(-1).includes('/Common/tcp { context all } /Common/http { context all }'));
 const op=operations.find(o=>o.task==='Rule attachment');
 assert.equal(op.readback(op,post,before),true);
 assert.equal(op.inverse(op,before),'modify ltm virtual /Common/qa_vip rules none');
 assert.doesNotMatch(program,/\b(?:load|modify|create|delete|save|submit|commit)\b/);
 assert.equal(program.match(/\btmsh\b/g).length,1);
 assert.ok(program.includes('timeout -k 1 30 tmsh -q -c "$query" </dev/null 2>&1'));
 assert.ok(program.includes('set -o pipefail'));
});

const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
function run(cases){
 const script=['set -uo pipefail',
  program.replace('/usr/bin/python -E -S -B -c',python+' -E -S -B -c'),
  'timeout(){',
  ' [[ $# == 7 && "$1 $2 $3 $4 $5 $6" == "-k 1 30 tmsh -q -c" ]] || return 90',
  ' local view',
  ' case "$7" in',
  "  'cd /Common; list ltm rule qa_rule') view=rule ;;",
  "  'cd /Common; list ltm virtual qa_vip') view=vip ;;",
  "  'cd /; list recursive') view=root ;;",
  '  *) return 91 ;;',
  ' esac',
  ' printf "%s" "${!view}"',
  ' [[ "$fault" != "$view" ]]',
  '}'];
 for(const [i,[fn,ok,root,patch={}]] of cases.entries()){
  const vars={root,rule:local(rule),vip:listing(root),attach_running:hash(before),fault:'',...patch};
  script.push(Object.entries(vars).map(([k,v])=>k+'='+quote(v)).join(' '),
   (ok?'':'! ')+fn+' || exit '+(i+1));
 }
 const r=spawnSync(bash,['--noprofile','--norc'],{input:script.join('\n')+'\n',encoding:'utf8',windowsHide:true,
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},timeout:60000});
 assert.ifError(r.error);
 assert.equal(r.status,0,'attachment stage '+r.status+' '+r.stderr);
 assert.equal(r.stdout+r.stderr,'');
}

test('one shell anchors the raw preimage, observes attachment and checks removal after two timestamp changes',{skip},()=>{
 run([['attach_retained',false,post],['attach_baseline extra',false,before],
  ['attach_baseline',false,before,{attach_running:'bad'}],['attach_baseline',false,before,{attach_running:hash(after)}],
  ['attach_baseline',true,before],['attach_retained',false,before],['attach_baseline',false,post],
  ['attach_retained',true,post],['attach_retained',false,post,{attach_running:hash(post)}],
  ['attach_baseline',true,after],['attach_retained',false,after]]);
});

test('scoped and complete reads must succeed and agree, including timestamps, wrapped rules and untouched siblings',{skip},()=>{
 run([['attach_baseline',true,before],
  ...['root','vip','rule'].map(fault=>['attach_retained',false,post,{fault}]),
  ['attach_retained',false,post,{vip:listing(post).replace(later,anchor)}],
  ['attach_retained',false,post,{vip:listing(post).replace('qa_rule','other')}],
  ['attach_retained',false,post,{rule:local(rule).replace('    when','when')}],
  ['attach_retained',false,post.replace('Log all','Log any')],
  ['attach_baseline',false,after.replace('vs-index 12','vs-index 13')],
  ['attach_retained',true,post],['attach_baseline',true,after]]);
});

// Exercise adversarial input vectors in a single Python process.
function project(rows){
 const code=program.split("/usr/bin/python -E -S -B -c '")[1].split("'")[0];
 const runner=[
  'import io,json,sys',
  'suite=json.load(sys.stdin)',
  'script=compile(suite["code"],"attach","exec")',
  'for index,(phase,data,expected,baseline,original) in enumerate(suite["rows"]):',
  ' sys.stdin=io.BytesIO(data.encode())',
  ' sys.stdout=io.StringIO()',
  ' sys.argv=["projection","root",phase,baseline,original]',
  ' try:',
  '  exec(script,{})',
  '  status=True',
  ' except (SystemExit,ValueError): status=False',
  ' assert status==expected,(index,phase,status)',
  ' assert bool(sys.stdout.getvalue())==expected'
 ].join('\n');
 const result=spawnSync(python,['-E','-S','-B','-c',runner],{encoding:'utf8',input:JSON.stringify({code,rows}),timeout:15000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
}

test('only one unambiguous top-level iRule, listener and pool are eligible, even with a matching input digest',()=>{
 const rows=[];
 const original=(data,ok=false)=>rows.push(['baseline',data,ok,hash(data),'fresh']);
 original(before,true);
 original(before.replaceAll('Common/','/Common/'),true);
 original(before.replace(':http',':80'),true);
 original(before.replace('    when HTTP_REQUEST { return }','when HTTP_REQUEST {\n    return\n}'),true);
 for(const bad of [post,before.replace("serverssl-use-sni disabled","serverssl-use-sni enabled"),before+vip,before+rule,before+pool,before.replace(pool,''),before.replace(vip,''),before.replace(rule,''),
  before.replace('HTTP_REQUEST','HTTP_RESPONSE'),before.replace('return','return; return'),
  before.replace('tcp { }','fastL4 { }'),before.replace('Common/http { }','Common/clientssl { }'),
  before.replace('Common/qa_rule','Other/qa_rule'),before.replace('qa_vip','QA_vip'),
  before.replace('pool Common/qa_origin\n','pool Common/other\n'),before.replace('ip-protocol tcp','ip-protocol udp'),
  before.replace('vlans-enabled','vlans-disabled'),before.replace('vs-index 12','vs-index 12\n    rules none'),
  before.replace('    mask',time+'    mask'),before.replace(anchor,'2026-02-31:11:10:09'),
  before.replace(rule,'sys folder Common/a {\n    description "x\n'+rule+'"\n}\n'),
  before.replace(vip,'ltm pool Common/outer {\n'+vip+'}\n'),
  before+'ltm virtual Common/sibling {\n    rules { Common/QA_rule }\n}\n',
  before.slice(0,-1),before+'warning\n',before+'x'.repeat(65537)+'\n',before+'\0\n'])original(bad);
 project(rows);
});

test('only the fixed single attachment and its listener timestamp may change',()=>{
 const rows=[];
 const check=(data,ok=false,baseline=before,stamp=anchor)=>rows.push(['retained',data,ok,hash(baseline),stamp]);
 check(post,true);
 check(post.replace(later,anchor),true);
 check(post.replace(attach,'    rules { Common/qa_rule }\n'),true);
 check(post.replace(time.replace(anchor,later),''),true,before.replace(time,''),'none');
 for(const bad of [post.replace(attach,''),post.replace(attach,attach+attach),
  post.replace('        Common/qa_rule','        Common/qa_rule\n        Common/other'),
  post.replace('        Common/qa_rule','        Other/qa_rule'),post.replace('        Common/qa_rule','        Common/QA_rule'),
  post.replace('    rules','        rules'),post.replace('    rules','    policies'),
  post.replace('vs-index 12','vs-index 13'),post.replace('monitor Common/http','monitor Common/tcp'),
  post.replace('11:10:00','11:10:11'),post.replace(later,'bad'),post.replace(time.replace(anchor,later),''),
  post.replace('    when','when'),post.replace('Common/qa_vip','/Common/qa_vip'),
  post.replace('    source ','    source  '),post.replace('Log all','Log some'),post+tail])check(bad);
 project(rows);
});
