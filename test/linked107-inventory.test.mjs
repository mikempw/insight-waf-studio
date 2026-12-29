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
// These bytes are fictional. Substitute their fingerprints only in the
// local stub, leaving the generated supervisor and diagnostic untouched.
const localPin='c52bdd8ce68544628cb79c35ecded929fc91043fdb5500a1b3a04cb35e0f534d';
const rootPin='b912bce3bf19ec8b5f095aa411a234f1c303c1b8dee2ef66f55b4c18be720566';
const stamp='2026-04-21:03:10:17';
const children=Array.from({length:11},(_,i)=>'apm policy customization-group Common/qa_ap_child_'+i+' {'+
 (i<6?'\n    create-time '+stamp+'\n    last-update-time '+stamp+'\n    source standard\n'+
 '    checksum synthetic\n    principal fixture\n}\n':' }\n'));
const enriched=profile.replace('    access-policy','    type ltm-apm\n    access-policy');
const pair=policy+enriched;
const objects=pair+children.join('');
const post=before+objects;
function synthetic(root=objects,local=scoped(pair)){
 const script=linkedInventory();
 for(const pin of [rootPin,localPin])assert.equal(script.split(pin).length,2);
 return script.replace(rootPin,sha(root.replaceAll(stamp,'STAMP'))).replace(localPin,sha(local));
}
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
const held='p='+quote(scoped(policy))+'\na='+quote(scoped(enriched))+'\nfull='+quote(post);
const setup=synthetic()+'\nempty_objects || exit 11\n'+held+'\n';
const shell={skip:!existsSync(bash)&&'Requires Bash'};

test('only a fixed pair on an identified disposable combined copy has a diagnostic',()=>{
 assert.throws(()=>linkedInventory('other'));
 for(const name of ['F5BIGIP1','F5BIGIP2']){
  const d=linkedDiagnosticProgram({...ref,name});
  assert.equal(d.split("tmsh -q -c 'cd /; list recursive'").length,2);
  assert.equal(d.match(/^same_copy \|\| exit/gm)?.length,2);
  for(const script of [d,linkedInventory()])
   assert.doesNotMatch(script,/\b(create(?!-time)|delete|modify|submit|load|save|commit|restore|password|passphrase)\b/);
 }
 for(const key in ref)assert.throws(()=>linkedDiagnosticProgram({...ref,[key]:undefined}));
 for(const patch of [{name:'other'},{modules:'apm,ltm'},{boot:ref.boot+'\n'},{disposableCopy:false}])
  assert.throws(()=>linkedDiagnosticProgram({...ref,...patch}));
 assert.throws(()=>linkedDiagnosticProgram(ref,'extra'));
});

test('scope and full digest match separately through retention and restoration',shell,()=>{
 assert.equal(run(setup+[
  'retained_object && owned || exit 12',
  'full='+quote(policy+before+(enriched+children.join('')).replaceAll(stamp,'2028-02-29:00:05:12')),
  'retained_object && owned || exit 13',
  'if empty_objects;then exit 14;fi',
  'p=""','a=""','full='+quote(before),'empty_objects || exit 15'
 ].join('\n')),'');
 assert.equal(run(linkedInventory()+'\nempty_objects || exit 16\n'+held+
  '\nif retained_object || owned; then exit 17; fi'),'');
});

test('the entire generated group is pinned in order except twelve identical, valid clock values',shell,()=>{
 const wrong=[
  after,before+pair,post.replace(children[10],''),post+children[10].replace('child_10','child_11'),
  before+pair+children.toReversed().join(''),post.replace('checksum synthetic','checksum altered'),
  post.replace('principal fixture','principal changed'),post.replace('source standard','source modern'),
  post.replace('    create-time','     create-time'),post.replace(stamp,'2026-04-21:03:10:18'),
  post.replaceAll(stamp,'2026-02-29:03:10:17'),post.replaceAll(stamp,'2026-04-21:03:10:60'),
  post.replaceAll(stamp,'STAMP'),post.replace('last-update-time','create-time'),
  post.replace('type ltm-apm','type other'),post.replace('private','sibling'),
  post.replace('Common/qa_ap_child_1 ','Other/qa_ap_child_1 '),post+children[0]
 ];
 assert.equal(run(setup+wrong.map((s,i)=>'full='+quote(s)+'\nif owned;then exit '+(30+i)+';fi').join('\n')),'');
});

test('independent checks survive a matching test digest for a malformed pair or group',shell,()=>{
 const wrong=[
  objects.replace('access-policy Common/qa_access','access-policy Common/other'),
  objects.replace('default-log-setting','other'),objects.replace('last-update-time','create-time'),
  objects.replace(children[10],''),objects.replace('    create-time '+stamp+'\n','')
 ];
 for(const obj of wrong){
  assert.equal(run(synthetic(obj)+'\nfull='+quote(before+obj)+'\nif owned;then exit 20;fi'),'');
 }
 const local=scoped(pair).replace('    type ltm-apm','    create-time '+stamp);
 assert.equal(run(synthetic(objects,local)+'\nempty_objects || exit 21\np='+quote(local)+
  '\nif retained_object;then exit 22;fi'),'');
});

test('one-sided, malformed, ambiguous or stale listings cannot authorize an inverse',shell,()=>{
 const bad=[
  ['retained_object','p=""'],['retained_object','a=""'],['retained_object','log=""'],
  ['retained_object','log='+quote(scoped(log)+'apm log-setting extra { }\n')],
  ['retained_object','p='+quote(policy)],['retained_object','p="$p$p"'],
  ['retained_object','a='+quote(scoped(enriched).replace('qa_access','wrong'))],
  ['retained_object','a='+quote(scoped(enriched).replace('default-log-setting','other'))],
  ['retained_object','a='+quote(scoped(profile))],
  ['retained_object','fail="apm profile"'],['retained_object','fail="apm log"'],
  ['owned','fail="recursive"'],
  ...[before,before+profile,post+profile,scoped(post),post.slice(0,-1),post.replace('type access-policy','caption qa'),
   post.replace('qa_access','other'),post.replace('    type','  type'),
   post.replace('log-settings','extra unknown\n    log-settings'),post.replace('default-log-setting }','other }'),
   post+'apm profile access Common/QA_AP { }\n',post+'apm profile access Common/other { }\n',
   post.replace('type access-policy','type access-policy\n    type access-policy')].map(s=>['owned','full='+quote(s)])
 ];
 assert.equal(run(setup+bad.map(([fn,patch],i)=>'if ('+patch+'\n'+fn+');then exit '+(21+i)+';fi').join('\n')),'');
});

test('initial presence, incomplete default log query and restored sibling changes stop the baseline',shell,()=>{
 const src=linkedInventory()+'\n';
 const cases=['log=""','fail="apm policy"','fail="recursive"','p='+quote(scoped(policy)),
  'p='+quote('apm profile access qa_access_old { }\n'),
  'full='+quote(after),'log='+quote('apm log-setting other { }\n'),
  ...[children[10],'apm profile access Common/QA_AP_old { }\n',
   'ltm virtual Common/other {\n    description Common/qa_access_old\n}\n']
   .map(s=>'running='+sha(before+s)+'\nfull='+quote(before+s))];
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
