// Only synthetic bytes and a local shell with tmsh/timeout stubbed.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {linkedInventory,linkedDiagnosticProgram,parseLinkedDiagnostic} from './linked107-inventory.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const policy='apm policy access-policy Common/qa_access {\n    type access-policy\n}\n';
const profile='apm profile access Common/qa_ap {\n    access-policy Common/qa_access\n    log-settings { Common/default-log-setting }\n}\n';
const log='apm log-setting Common/default-log-setting { }\n';
const before='sys global-settings {\n    hostname private.invalid\n}\n'+log;
const after=before+profile+policy;
const scoped=text=>text.replaceAll('Common/','');
const ref={name:'F5BIGIP1',modules:'apm,asm,ltm',disposableCopy:true,running:sha(before),
 saved:sha('saved'),boot:sha('boot'),config:sha('config'),point:sha('point'),target:sha('target')};
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const python=process.platform==='win32'?'python':'python3';
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const stub=[
 'running='+ref.running,'full='+quote(before),'log='+quote(scoped(log)),
 'p=""','a=""','fail=""',
 'tmsh(){',
 ' [[ $# == 3 && $1 = -q && $2 = -c ]] || return 1',
 ' case "$3" in',
 ' "cd /Common; list apm policy access-policy") printf "%s" "$p" ;;',
 ' "cd /Common; list apm profile access") printf "%s" "$a" ;;',
 ' "cd /Common; list apm log-setting") printf "%s" "$log" ;;',
 ' "cd /; list recursive") printf "%s" "$full" ;;',
 ' *) return 1 ;; esac',
 ' [[ ! $fail || $3 != *"$fail"* ]]',
 '}',
 'sha256sum(){ case "$1" in',
 ' /proc/sys/kernel/random/boot_id) if [[ $drift && $result ]]; then echo changed;else echo '+ref.boot+';fi ;;',
 ' /config/bigip.conf) echo simulated ;;',
 ' "") read -r value;echo '+ref.saved+' ;;',
 ' *) return 1 ;; esac; }',
 'timeout(){ [[ "$1 $2 $3 $4" = "-k 1 30 tmsh" ]] || return 1; shift 4; tmsh "$@"; }'
].join('\n');
function run(script,status=0){
 const p=spawnSync(bash,['--noprofile','--norc'],{
  input:stub+'\n'+script.replaceAll('/usr/bin/python -E -S -B -c',python+' -E -S -B -c')+'\n',
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},timeout:20000,encoding:'utf8'});
 assert.ifError(p.error);
 assert.doesNotMatch(p.stderr+p.stdout,/private|invalid|Common|qa_|secret|[a-f0-9]{64}/i);
 assert.equal(p.stderr,'');
 assert.equal(p.status,status);
 if(status)assert.equal(p.stdout,'');
 return p.stdout;
}
const held='p='+quote(scoped(policy))+'\na='+quote(scoped(profile))+'\nfull='+quote(after);
const setup=linkedInventory()+'\nempty_objects || exit 11\n'+held+'\n';
const shell={skip:!existsSync(bash)&&'Requires Bash'};

test('only a fixed pair on an identified disposable combined copy has a diagnostic',()=>{
 assert.throws(()=>linkedInventory('other'));
 for(const name of ['F5BIGIP1','F5BIGIP2']){
  const d=linkedDiagnosticProgram({...ref,name});
  assert.equal(d.split("tmsh -q -c 'cd /; list recursive'").length,2);
  assert.equal(d.match(/^same_copy \|\| exit/gm)?.length,2);
  for(const script of [d,linkedInventory()])
   assert.doesNotMatch(script,/\b(create|delete|modify|submit|load|save|commit|restore|password|passphrase)\b/);
 }
 for(const key in ref)assert.throws(()=>linkedDiagnosticProgram({...ref,[key]:undefined}));
 for(const patch of [{name:'other'},{modules:'apm,ltm'},{boot:ref.boot+'\n'},{disposableCopy:false}])
  assert.throws(()=>linkedDiagnosticProgram({...ref,...patch}));
 assert.throws(()=>linkedDiagnosticProgram(ref,'extra'));
});

test('scope and full digest match separately through retention and restoration',shell,()=>{
 const expanded=profile.replace(' { Common/default-log-setting }',' {\n        Common/default-log-setting\n    }');
 assert.equal(run(setup+[
  'retained_object && owned || exit 12',
  'a='+quote(scoped(expanded)),'full='+quote(before+policy+expanded),
  'retained_object && owned || exit 13',
  'if empty_objects;then exit 14;fi',
  'p=""','a=""','full='+quote(before),'empty_objects || exit 15'
 ].join('\n')),'');
});

test('one-sided, malformed, ambiguous or stale listings cannot authorize an inverse',shell,()=>{
 const bad=[
  ['retained_object','p=""'],['retained_object','a=""'],['retained_object','log=""'],
  ['retained_object','log='+quote(scoped(log)+'apm log-setting extra { }\n')],
  ['retained_object','p='+quote(policy)],['retained_object','p="$p$p"'],
  ['retained_object','a='+quote(scoped(profile).replace('qa_access','wrong'))],
  ['retained_object','a='+quote(scoped(profile).replace('default-log-setting','other'))],
  ['retained_object','fail="apm profile"'],['retained_object','fail="apm log"'],
  ['owned','fail="recursive"'],
  ...[before,before+profile,after+profile,scoped(after),after.slice(0,-1),after.replace('type access-policy','caption qa'),
   after.replace('qa_access','other'),after.replace('private','sibling'),after.replace('    type','  type'),
   after.replace('log-settings','extra unknown\n    log-settings'),after.replace('default-log-setting }','other }'),
   after+'apm profile access Common/QA_AP { }\n',after+'apm profile access Common/other { }\n',
   after.replace('type access-policy','type access-policy\n    type access-policy')].map(s=>['owned','full='+quote(s)])
 ];
 assert.equal(run(setup+bad.map(([fn,patch],i)=>'if ('+patch+'\n'+fn+');then exit '+(21+i)+';fi').join('\n')),'');
});

test('initial presence, incomplete default log query and restored sibling changes stop the baseline',shell,()=>{
 const src=linkedInventory()+'\n';
 const cases=['log=""','fail="apm policy"','fail="recursive"','p='+quote(scoped(policy)),
  'full='+quote(after),'log='+quote('apm log-setting other { }\n')];
 assert.equal(run(src+cases.map((s,i)=>'if ('+s+'\nempty_objects);then exit '+(61+i)+';fi').join('\n')+
  '\nempty_objects || exit 70\nlog="$log"'+quote('apm log-setting extra { }\n')+'\nif empty_objects;then exit 71;fi'),'');
});

test('expanded defaults expose only allowlisted names and match flags, never unexpected values',shell,()=>{
 const diag=linkedDiagnosticProgram(ref);
 const report=s=>parseLinkedDiagnostic(run('full='+quote(s)+'\n'+diag).trimEnd());
 const exact=report(after);
 assert.deepEqual(exact,{policyPresent:true,profilePresent:true,typeMatches:true,bindingMatches:true,logMatches:true,
  exactPolicy:true,exactProfile:true,related:false,remainderMatches:true,
  policyFields:['type'],profileFields:['access-policy','log-settings']});
 const extras=after.replace('    access-policy','    defaults-from private\n    secret-property secret\n    type ltm-apm\n    access-policy')
  .replace('    type access-policy','    caption secret\n    type access-policy');
 assert.deepEqual(report(extras),{...exact,exactPolicy:false,exactProfile:false,policyFields:['caption','type'],
  profileFields:['access-policy','defaults-from','log-settings','type']});
 assert.deepEqual(report(after.replace('qa_access','unexpected')+'ltm virtual Common/other {\n    description qa_ap\n}\n'),
  {...exact,bindingMatches:false,exactProfile:false,related:true,remainderMatches:false});
 assert.deepEqual(report(before),{policyPresent:false,profilePresent:false,typeMatches:false,bindingMatches:false,
  logMatches:false,exactPolicy:false,exactProfile:false,related:false,remainderMatches:true,policyFields:[],profileFields:[]});
 run('fail=recursive\n'+diag,72);
 run('drift=yes\n'+diag,73);
 run('full='+quote(after+policy)+'\n'+diag,72);
});

test('diagnostic parser rejects noncanonical names and impossible flag combinations',()=>{
 const line='LINKED107 1 1 1 1 1 1 1 0 1 type access-policy,log-settings';
 for(const bad of [line+' ',line+'\n',line+' secret',line.replace('type','type,type'),
  line.replace('type','-'),line.replace('type','caption,type'),line.replace('1 1','0 0'),
  line.replace('1 1','1 2'),line.replace('access-policy,log-settings','log-settings,access-policy'),
  line.replace('type','secret'),null,{},'x'.repeat(1025)])
  assert.throws(()=>parseLinkedDiagnostic(bad),{message:'LINKED_INVENTORY_UNCONFIRMED'});
});
