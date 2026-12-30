// The paired fps-form checks cover verification only. All inventory,
// ownership and removal checks below use synthetic TMSH fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fps107,fpsUndo,fpsInventory,fpsTrialInventory,fpsPlanInventory,fpsFirst,fpsSecond} from '../lib/fps107-inventory.mjs';
import {remedyCases,remedyScope} from './remedy107.mjs';
import {previewDeclaration} from '../public/operation-exercise.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const declarations=new Map(remedyCases().declarations);
const record=JSON.parse(readFileSync(new URL('../evidence/remedy-107-exact.json',import.meta.url)));

test('row 39 selects only the paired wizard file and its matching inverse',()=>{
 const {key,merge,undo}=fps107;
 const op=extendedOperation('fps','Protection profile');
 assert.ok(Object.isFrozen(fps107));
 assert.equal(record.scope,remedyScope());
 assert.deepEqual(record.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 assert.equal(key,'security anti-fraud profile /Common/qa_fraud');
 assert.equal(merge,declarations.get('fps-form'));
 assert.equal(merge,previewDeclaration(op));
 assert.equal(undo,'delete '+key);
 for(const result of record.results){
  assert.equal(result.validationOnly,true);
  assert.equal(result.status,'DISCARDED');
  assert.equal(result.productionApproved,false);
  assert.deepEqual(result.checks.filter(x=>x.id==='fps-form'),[{id:'fps-form',merge:'ACCEPTED'}]);
 }
 assert.equal(fpsUndo(merge,undo),true);
 for(const other of [op.compile(op),declarations.get('fps-merge'),merge.trimEnd(),merge+merge,
  merge.replace('description qa','description other'),merge.replace('/Common/','/Other/'),null])
  assert.equal(fpsUndo(other,undo),false);
 for(const other of [undo+' ',undo+'\n',undo.replace('qa_fraud','qa_fps'),'delete security anti-fraud profile all',null])
  assert.equal(fpsUndo(merge,other),false);
 assert.equal(fpsUndo(merge,undo,undefined),false);
 assert.throws(()=>fpsInventory('fps'),/FPS_107_SCOPE/);
 assert.doesNotMatch(fpsInventory(),/\b(create|modify|delete|submit|save|load|commit)\b/);
});

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const prefix='sys global-settings {\n    hostname local.invalid\n}\n';
const suffix='ltm rule Common/other {\nwhen HTTP_REQUEST { return }\n}\n'+
 'security log profile "Common/Log all requests" { }\n';
const base=prefix+suffix;
const levels='sys provision ltm {\n    level nominal\n}\nsys provision fps {\n    level nominal\n}\nsys provision pem {\n    level none\n}\n';
const body=`    alert-path /Synthetic1/
    alert-token-header Synthetic1
    app-service none
    auto-transactions {
        strong-integrity {
            parameter Synthetic1
        }
    }
    config-location /Synthetic1/
    cookies {
        client-side Synthetic1
        components-state Synthetic1
        encryption-disabled Synthetic1
        fingerprint Synthetic1
        html-field-obfuscation Synthetic1
        malware-forensic Synthetic1
        malware-guid Synthetic1
        rules Synthetic1
        secure-alert Synthetic1
        secure-channel Synthetic1
        transaction-data Synthetic1
        user-inspection Synthetic1
        user-name Synthetic1
    }
    description qa
    fingerprint {
        location /Synthetic1.js
    }
    forensic {
        alert-path /Synthetic1/
        cloud-config-path /Synthetic1/
        exe-location /Synthetic1.js
        self-post-location /Synthetic1.js
        skip-path /Synthetic1/
    }
    javascript-location /Synthetic1/
    javascript-removal-location /Synthetic1.js
    malware {
        bait-location /Synthetic1.js
        flash-cookie-location /Synthetic1.js
        same-domain-scripts-validation-header Synthetic1
        self-bait-header Synthetic1
        source-integrity-location /Synthetic1/
    }
    phishing {
        alert-path /Synthetic1/
        css-attribute-name Synthetic1
        css-location /Synthetic1.js
        image-location /Synthetic1.js
    }
    referrer-info-header Synthetic1
    risk-engine-path /Synthetic1/
    suggested-username-header Synthetic1
`;
const local='security anti-fraud profile qa_fraud {\n'+body+'}\n';
const root=local.replace('qa_fraud','Common/qa_fraud');
const post=prefix+root+suffix;
// Substitute only in a private test string. The guest has no input that
// lets an operator change the measured namespace baseline.
const dataSafe='security anti-fraud profile Common/access-logonpage-protection-datasafe {\n'+
 Array.from({length:212},(_,i)=>'    synthetic '+i+'\n').join('')+'}\n';
const antifraud='security anti-fraud profile Common/antifraud {\n    description synthetic\n}\n';
const defaults=dataSafe+antifraud;
const measured='e2839eba62731765057e7ca8c8b362fda2c176314502fa7592c8217a508bf4e8';
const synthetic=fpsInventory().replace(measured,hash(defaults));
const literal=s=>"$'"+Buffer.from(s).toString('hex').replace(/../g,x=>'\\x'+x)+"'";

function run(rows){
 const form=fps107;
 const input=[
  synthetic.replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c'),
  'defaults='+literal(defaults),
  'tmsh(){',
  ' [[ $# = 3 && $1 = -q && $2 = -c ]] || return 80',
  ' local field',
  ' case "$3" in',
  "  'cd /; list recursive') field=everything ;;",
  "  'cd /;list security anti-fraud profile recursive') field=namespace ;;",
  "  'cd /Common; list security anti-fraud profile qa_fraud') field=listing ;;",
  "  'list sys provision level') field=levels ;;",
  '  *) return 81 ;;',
  ' esac',
  ' if [[ "$field" = namespace ]];then printf "%s" "$defaults";fi',
  ' printf "%s" "${!field}"',
  ' [[ "$field" != "$fault" ]]',
  '}'
 ];
 for(const [i,[fn,pass,patch={}]] of rows.entries()){
  const empty=fn==='empty_objects';
  const vars={everything:empty?base:post,namespace:empty?'':root,listing:local,
   running:hash(base),object:form.key,levels,fault:'',...patch};
  input.push(Object.entries(vars).map(([name,val])=>name+'='+literal(val)).join(' '),
   (pass?'':'! ')+fn+' || exit '+(i+1));
 }
 const result=spawnSync(bash,['--noprofile','--norc'],{input:input.join('\n')+'\n',encoding:'utf8',
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},timeout:60000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.stdout+result.stderr,'');
 assert.equal(result.status,0,'FPS fixture #'+result.status);
}

// Run the parser cases in one Python process. The separate
// Bash tests below still exercise the actual query and pipeline guards.
function projections(rows,script=synthetic){
 const code=script.split("/usr/bin/python -E -S -B -c '")[1].split("'")[0];
 const runner=String.raw`
import io,json,sys
suite=json.load(sys.stdin)
code=compile(suite["code"],"projection","exec")
for index,(view,data,digest,expected) in enumerate(suite["rows"]):
 sys.stdin=io.BytesIO(data.encode())
 sys.stdout=io.StringIO()
 sys.argv=["projection",view,digest]
 try:
  exec(code,{})
  status=0
 except SystemExit as error:
  status=error.code
 assert status==(1 if expected is False else 0),(view,index,status)
 assert sys.stdout.getvalue()==(expected or ""),(view,index)
`;
 const result=spawnSync(win?'python':'python3',['-E','-S','-B','-c',runner],{
  input:JSON.stringify({code,rows:rows.map(([view,data,expected=false,baseline=base])=>[view,data,hash(baseline),expected])}),
  encoding:'utf8',timeout:15000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
}

test('the production projection never accepts the substituted test namespace',{skip},()=>{
 assert.equal(defaults.split('\n').length-1,217);
 assert.equal(fpsInventory().split(measured).length,2);
 assert.ok(!fpsInventory().includes(hash(defaults)));
 assert.throws(()=>fpsInventory(hash(defaults)));
 projections([['empty',defaults],['namespace',defaults+root]],fpsInventory());
});

test('both sides of the trial require an absent target, unchanged defaults and exact FPS and LTM allocation',{skip},()=>{
 const rows=[['before',base,''],['levels',levels,''],['empty',defaults,''],['empty',''],['empty','\n'],['empty',root],
  ['empty','Warning\n'],['before',post],['before',base.replace('local','changed')],['before','',false,'']];
 for(const bad of [levels.replace('fps','asm'),levels.replace('ltm','asm'),levels.replace('none','nominal'),
  levels.replaceAll('nominal','minimum'),levels+levels,levels.slice(0,-2),levels+'Warning\n'])
  rows.push(['levels',bad]);
 for(const sibling of [root,root.replace('Common/qa_fraud','Other/qa_fraud'),root.replace('qa_fraud','qa_fps'),
  'ltm virtual Common/test {\n    profiles { Common/QA_FRAUD { } }\n}\n',
  'ltm rule Common/use {\nwhen CLIENT_ACCEPTED { log local0. "qa_fraud" }\n}\n',
  prefix,'Warning\n','security anti-fraud profile Common/partial {\n'])
  rows.push(['before',base+sibling,false,base+sibling]);
 projections(rows);
 run([['empty_objects',true],...[{fault:'levels'},{fault:'namespace'},{fault:'everything'},
  {namespace:root},{running:'x'},{object:fps107.key.replace('qa_fraud','qa_fps')}].map(patch=>['empty_objects',false,patch])]);
});

test('only the owned FPS stanza may be projected out of the measured namespace',{skip},()=>{
 const rows=[['namespace',defaults+root,hash(body)],['namespace',root+defaults,hash(body)],
  ['namespace',dataSafe+root+antifraud,hash(body)],['namespace',defaults+root.replace('Common/','/Common/'),hash(body)],
  ['namespace',defaults],['namespace',defaults+root+root],['namespace',defaults+local],
  ['namespace',defaults+root.replace('qa_fraud','qa_fps')],['namespace',defaults+root.replace(body,body+body)],
  ['namespace',defaults.replace('    synthetic 1\n',root+'    synthetic 1\n')],['empty',defaults+root]];
 for(const bad of [antifraud+dataSafe,antifraud,dataSafe,defaults.replace('synthetic 1','synthetic 0'),
  defaults.replace('Common/','/Common/'),defaults.trimEnd(),defaults+'\n',defaults+'Warning\n']){
  rows.push(['empty',bad],['namespace',bad+root]);
 }
 projections(rows);
});

test('retention and removal require the exact generated profile shape and unchanged recursive sibling bytes',{skip},()=>{
 const rows=[['local',local,hash(body)],['namespace',root],['owned',post,hash(body)],
  ['owned',post.replace('Common/qa_fraud','/Common/qa_fraud'),hash(body)],
  ['namespace',root+root],['namespace',local],['owned',post+root],
  ['owned',post.replace('hostname ','hostname  ')],['owned',base],
  ['owned',post.replace('Common/qa_fraud','Other/qa_fraud')]];
 for(const bad of [local.replace(body,'    description qa\n'),local.replace('app-service none','app-service linked'),
  local.replace('Synthetic1','../example'),local.replace('Synthetic1','x;quit'),local.replace('Synthetic1','x'.repeat(65)),
  local.replace('javascript-location','another-location'),root,local.slice(0,-1),local+local,local+'Warning\n',local.replace('qa_fraud','qa_fps'),
  local.replace(body,body+body),local.replace(body,body+'    app-service Common/other\n'),
  local.replace('description qa','description "qa"'),local.replace('description qa','description new'),
  local.replace('description qa','description qa; quit'),local.replace(body,''),
  local.replace(body,'    description qa\0\n')])
  rows.push(['local',bad]);
 for(const [left,right] of [['ltm rule Common/private {\n    set x "\n','"\n}\n'],
  ['ltm pool Common/test {\n','}\n']])
  rows.push(['owned',left+root+right,false,left+right]);
 projections(rows);
 run([['retained_object',true],['owned',true],
  ['owned',false,{listing:local.replace('Synthetic1','Synthetic2')}],
  ['owned',false,{listing:local.replace('    description','  description')}],
  ['owned',false,{namespace:root.replace('    description','  description')}],
  ...['levels','namespace','listing','everything'].map(fault=>['owned',false,{fault}])]);
});

test('FPS deprecation notice must be exact, first and confined to its property reads',{skip},()=>{
 const w='[api-status-warning] security/anti-fraud/profile, properties : deprecated : parameter\n';
 projections([['empty',w+defaults,''],['namespace',w+defaults+root,hash(body)],['local',w+local,hash(body)],
  ['empty',w+w+defaults],['empty',defaults+w],['empty',w.trimEnd()+'!\n'+defaults],
  ['namespace',defaults+w+root],['local',w+w+local],['local',local+w],['before',w+base,false,w+base]]);
});

test('each FPS trial binds only its own measured baseline',()=>{
 assert.equal(fpsTrialInventory('F5BIGIP1'),fpsInventory());
 assert.notEqual(fpsFirst,fpsSecond);
 assert.equal(fpsTrialInventory('F5BIGIP2'),fpsInventory().replace(fpsFirst,fpsSecond));
 for(const name of [null,undefined,'F5BIGIP3',fpsFirst])assert.throws(()=>fpsTrialInventory(name));
 assert.throws(()=>fpsTrialInventory('F5BIGIP2',fpsFirst));
});

test('the controller binds one measured namespace through both phases',{skip},()=>{
 const h=hash(defaults),alt=defaults.replace('synthetic 0','synthetic 7');
 const script=fpsPlanInventory().replace(fpsFirst,h).replace(fpsSecond,hash(alt));
 projections([['original_scope',defaults,h],['changed_scope',defaults+root,h],
  ['original_scope',alt,hash(alt)],['changed_scope',alt+root,hash(alt)],
  ['original_scope',defaults+root],['changed_scope',defaults],['changed_scope',alt+root+root],
  ['original_scope',alt.replace('synthetic 7','synthetic 9')]],script);
 assert.throws(()=>fpsPlanInventory(h));
});
