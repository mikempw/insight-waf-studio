import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fixedTemplate107 as file,templatePlan107 as plan,templateReadback107 as readback,
 templateRestored107 as restored,templateInventory} from '../lib/template107.mjs';
import {remedyCases,remedyScope} from './remedy107.mjs';
import receipt from '../evidence/remedy-107-exact.json' with {type:'json'};

const files=Object.fromEntries(remedyCases().declarations);
const provision=id=>'sys provision '+id+' { level nominal }\n';
const service='sys application service /Common/other { template none }\n';
const base=provision('ltm')+provision('asm')+service;
const snapshot=inventory=>({version:'17.5.1.6',build:'0.0.25',inventory});
const before=snapshot(base),after=snapshot(base+file);
const undo='delete sys application template /Common/qa_template';

test('the exact template-action file has two discarded merge results and no live inverse evidence',()=>{
 assert.equal(file,files['template-action']);
 assert.equal(receipt.scope,remedyScope());
 assert.deepEqual(receipt.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const r of receipt.results){
  assert.deepEqual(r.checks.filter(c=>c.id==='template-action'),[{id:'template-action',merge:'ACCEPTED'}]);
  assert.deepEqual([r.status,r.validationOnly,r.productionApproved],['DISCARDED',true,false]);
  const original=snapshot(r.modules.split(',').map(provision).join(''));
  const p=plan(file,original);
  assert.equal(p.modules,r.modules);
  assert.equal(p.mergeHash,'e02de29b6dd04d07b3aa7fa380fe8a18bd50667693e347744a86488d4fa14fd7');
  assert.equal(p.merge,file);
  assert.equal(p.desired,original.inventory+file);
  assert.equal(p.undo,undo);
  assert.equal(p.decision,'REVIEW');
  for(const key of ['applianceVerified','rollbackVerified','productionApproved','deploymentEnabled'])assert.equal(p[key],false);
  assert.throws(()=>{p.undo='other'},TypeError);
 }
});

test('only the detached definition is modeled, with no additional Tcl, presentation, variables or ownership',()=>{
 for(const change of [files['template-merge'],files['template-presentation'],file+file,file.trim(),
  file.replace('return','return; return'),file.replace('return','return\n'),file.replace('qa_template','other'),
  file.replace('description qa','description qa app-service /Common/other'),file.replace('return',' return')]){
  assert.throws(()=>plan(change,before),/TEMPLATE_PROPOSAL/);
  assert.throws(()=>readback(file,before,snapshot(base+change),undo),/TEMPLATE_/);
 }
 assert.throws(()=>plan(file,before,undo),/TEMPLATE_PROPOSAL/);
});

test('version, module levels, dependencies and absence are required before planning',()=>{
 for(const patch of [{version:'17.5.1'},{build:'0.0.26'},{extra:true},{inventory:undefined}])
  assert.throws(()=>plan(file,{...before,...patch}),/TEMPLATE_/);
 for(const input of [null,'',base.trimEnd(),base+'\0\n',base.repeat(1000),provision('asm'),base+provision('apm'),
  base.replace('nominal','minimum'),base+provision('ltm'),base+service.replace('/Common/other','Common/Other'),
  base+file,base+file.replace('/Common/','Common/'),base+file.replace('qa_template','other'),
  base.replace('template none','template /Common/qa_template'),base.replace('template none','template /Common/third'),
  base.replace('other','QA_TEMPLATE'),base+service.replace('none','none variables { }')]){
  assert.throws(()=>plan(file,snapshot(input)),/TEMPLATE_/);
 }
});

test('synthetic readback and recovery require the scoped inverse and every unrelated byte',()=>{
 assert.equal(readback(file,before,after,undo),true);
 assert.equal(readback(file,before,snapshot(file.replace(' /Common/',' Common/')+base),undo),true);
 assert.equal(restored(file,before,snapshot(base),undo),true);
 for(const wrong of [undo+'\n',undo+'; '+undo,undo.replace('qa_template','other'),file,'',null]){
  assert.throws(()=>readback(file,before,after,wrong),/TEMPLATE_INVERSE/);
  assert.throws(()=>restored(file,before,before,wrong),/TEMPLATE_INVERSE/);
 }
 for(const drift of [base.replace('other','additional'),base.replace('asm','apm'),base.replace(service,''),base+provision('gtm')]){
  assert.throws(()=>readback(file,before,snapshot(drift+file),undo),/TEMPLATE_/);
  assert.throws(()=>restored(file,before,snapshot(drift),undo),/TEMPLATE_/);
 }
 assert.throws(()=>readback(file,before,before,undo),/TEMPLATE_READBACK/);
 assert.throws(()=>readback(file,before,snapshot(base+file+file),undo),/TEMPLATE_CONFLICT/);
 assert.throws(()=>restored(file,before,after,undo),/TEMPLATE_CONFLICT/);
});

// Exercise the guest shell with only a synthetic, local tmsh stub.
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const original='sys global-settings {\n    hostname lab.invalid\n}\n';
const first='sys application template Common/other {\n    description sibling\n}\n';
const last='sys application template Common/second {\n    actions {\n        definition {\n        }\n    }\n}\n';
const originalTemplates=first+last;
const local=`sys application template qa_template {
    actions {
        definition {
            html-help {
            }
            implementation {
                return
            }
            macro {
            }
            presentation {
            }
            role-acl none
            run-as none
        }
    }
    description qa
    ignore-verification false
    partition Common
    prerequisite-errors none
    requires-bigip-version-max none
    requires-bigip-version-min none
    requires-modules none
    signing-key none
    tmpl-checksum none
    tmpl-signature none
    total-signing-status not-all-signed
    verification-status none
}
`;
const target=local.replace('template qa_template','template Common/qa_template');
const post=first+target+last;
const hash=s=>createHash('sha256').update(s).digest('hex');
const literal=s=>"$'"+Buffer.from(s).toString('hex').replace(/../g,x=>'\\x'+x)+"'";
function run(rows){
 const shell=[
  templateInventory().replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c'),
  'tmsh(){',
  ' [[ $# == 3 && $1 == -q && $2 == -c ]] || return 80',
  ' case "$3" in',
  "  'cd /; list recursive') printf '%s' \"$root\"; return \"$root_status\" ;;",
  "  'cd /; list sys application template recursive') printf '%s' \"$templates\"; return \"$template_status\" ;;",
  "  'cd /Common; list sys application template qa_template') printf '%s' \"$scoped\"; return \"$local_status\" ;;",
  '  *) return 81 ;;',
  ' esac',
  '}',
  'first_read(){ unset template_scoped_base; empty_objects && [[ $template_scoped_base == '+hash(originalTemplates)+' ]]; }',
  'restore_check(){ first_read && templates="$changed" && empty_objects; }',
  'multiple(){ first_read && templates="$changed" && owned && templates="$prior" && empty_objects; }',
  'large(){',
  ' templates=$(printf "sys application template Common/size {\\n"; for ((i=0;i<35960;i++)); do echo "    opaque $i"; done; echo "}")',
  ' templates+=$\'\\n\'',
  ' unset template_scoped_base',
  ' empty_objects && templates+="$target" && owned',
  '}',
  'target='+literal(target)+' prior='+literal(originalTemplates)+' changed='+literal(post)
 ];
 for(const [i,[fn,want,templates=post,scoped=local,root=original,extra='']] of rows.entries()){
  shell.push('root='+literal(root)+' scoped='+literal(scoped)+' templates='+literal(templates)+' object='+literal(undo.slice(7))+
   ' running='+hash(original)+' template_scoped_base='+hash(originalTemplates)+' root_status=0 local_status=0 template_status=0 '+extra,
   (want?'':'! ')+fn+' || exit '+(i+1));
 }
 const result=spawnSync(bash,['--noprofile','--norc'],{input:shell.join('\n')+'\n',encoding:'utf8',
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},windowsHide:true,timeout:45000});
 assert.ifError(result.error);
 assert.equal(result.stdout+result.stderr,'');
 assert.equal(result.status,0,'projection case '+result.status);
}
test('template baseline survives through owned and restoration on a separate raw namespace',{skip},()=>{
 assert.throws(()=>templateInventory('anything'));
 assert.doesNotMatch(templateInventory(),/\b(?:create|modify|delete|submit|save|load|commit)\b/);
 const rows=[['first_read',true,originalTemplates],['multiple',true,originalTemplates],['large',true],
  ['restore_check',false,originalTemplates],['empty_objects',true,originalTemplates],['first_read',false,post],
  ['empty_objects',false,originalTemplates,local,original,'root_status=1'],
  ['empty_objects',false,originalTemplates,local,original,'template_status=1'],
  ['empty_objects',false,originalTemplates,local,original,'running=bad'],
  ['empty_objects',false,originalTemplates,local,original,'object=other'],
  ['empty_objects',false,originalTemplates,local,original,'template_scoped_base=bad'],
  ['empty_objects',false,originalTemplates,local,original,'template_scoped_base='+hash(original)],
  ['empty_objects',false,originalTemplates.replace('other','other2')],['first_read',false,''],
  ['first_read',false,first+'partial\n'],['first_read',false,first.slice(0,-1)],['empty_objects extra',false,originalTemplates]];
 for(const ref of ['sys application service Common/service {\n    template Common/qa_template\n}\n',
  'sys folder Common/example {\n    description "QA_TEMPLATE"\n}\n']){
  const root=original+ref;
  rows.push(['first_read',false,originalTemplates,local,root,'running='+hash(root)],
   ['owned',false,post,local,root,'running='+hash(root)]);
 }
 run(rows);
});
test('local, full template and root projections have independent failure and drift guards',{skip},()=>{
 const rows=[['owned',true],['owned',true,target+originalTemplates],['owned',true,originalTemplates+target],
  ['owned',false,post,local,original,'local_status=1'],['owned',false,post,local,original,'root_status=1'],
  ['owned',false,post,local,original,'template_status=1'],['owned',false,post,local,original,'template_scoped_base='],
  ['owned',false,post,local,original,'template_scoped_base='+hash(original)],
  ['owned',false,post,local,original.replace('hostname ','hostname  ')],
  ['owned',false,post.replace('description sibling','description  sibling')],
  ['owned',false,originalTemplates],['owned',false,post+target],['owned',false,post.replace(target,file)],
  ['owned',false,post.replace('Common/qa_template','Common/QA_Template')]];
 for(const name of ['qa_template','Common/QA_template','Other/qa_template']){
  const line='sys application template '+name+' { }\n';
  rows.push(['first_read',false,originalTemplates+line],['owned',false,post+line,local,original,
   'template_scoped_base='+hash(originalTemplates+line)]);
 }
 run(rows);
});
test('exact multiline readback rejects modified Tcl, changed defaults and additional fields',{skip},()=>{
 const rows=[['retained_object',false,post,target],['retained_object',true,post,local]];
 for(const bad of ['',local+local,local.slice(0,-1),local.replace('qa_template','other'),
  local.replace('description qa','description qb'),local.replace('description qa','description qa\n    other none'),
  local.replace('definition','other'),local.replace('return','return 1'),local.replace('return','return; return'),
  local.replace('return','return\nreturn'),local.replace('return',' return'),local.replace('return','\0return'),
  local.replace('partition Common','partition Other'),local.replace('ignore-verification false','ignore-verification true'),
  local.replace('role-acl none','role-acl admin'),local.replace('macro {\n            }','macro { }'),local+'Warning\n']){
  rows.push(['retained_object',false,post,bad],['owned',false,first+bad.replace('template qa_template','template Common/qa_template')+last]);
 }
 run(rows);
});
