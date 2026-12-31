// Local-only synthetic testing of direct and resumed recovery. No SSH,
// enrollment, approval, device reads, or simulated release evidence.
import assert from 'node:assert/strict';
import test from 'node:test';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {request107,requestInventory,requestPlanInventory} from '../lib/request107-inventory.mjs';
import {requestTrialScope,qualifiedRequest} from '../lib/request107-qualification.mjs';
import {request107Guest} from '../lib/file107-guest.mjs';
import {pairedRows,pairedShell,pairedUndo,pairedState,requirePaired107} from '../lib/paired107.mjs';
import {pairedFileFamilies} from '../public/file-scope107.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {requestLifecycleFixture} from './request107-lifecycle.mjs';
import {requestCases} from './request107.mjs';
import {builder} from './temporal-attended.mjs';

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const base='sys global-settings {\n    hostname apm.invalid\n}\n';
const names='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ');
const provision=names.map(name=>'sys provision '+name+' {\n    level '+(['apm','ltm'].includes(name)?'nominal':'none')+'\n}\n').join('');
const owned=[
 'apm policy access-policy Common/qa_request {',
 '    default-ending Common/qa_request_reject','    items {','        Common/qa_request_reject { }','        Common/qa_request_start { }','    }',
 '    per-req-policy-properties {','        Common/qa_request { }','    }',
 '    start-item Common/qa_request_start','    type per-rq-policy','}',
 'apm policy policy-item Common/qa_request_reject {','    agents {','        Common/qa_request_reject_ag {',
 '            type ending-reject','        }','    }','    caption Reject','    item-type ending','}',
 'apm policy policy-item Common/qa_request_start {','    caption Start','    rules {','        {','            caption fallback',
 '            next-item Common/qa_request_reject','        }','    }','}',
 'apm policy agent ending-reject Common/qa_request_reject_ag { }',''
].join('\n');
// Synthetic labels, timestamps, file metadata and references only. No
// appliance export or generated principal is written to the test output.
const generatedGroups=['eps','errormap','framework_installation','general_ui','logout'].map((suffix,i)=>[
 'apm policy customization-group Common/qa_request_'+suffix+' {',
 '    checksum SHA1:01:'+hash(suffix).slice(0,40),
 '    create-time 2026-01-14:15:48:17',
 '    created-by demo',
 '    last-update-time 2026-01-14:15:48:18',
 '    mode 33188','    revision 1','    size '+(120+i),
 '    source Common/standard','    type '+suffix.replaceAll('_','-'),
 '    updated-by demo','}',''
].join('\n'));
const generatedSet=[
 'apm policy customization-group-set Common/qa_request {',
 '    accept-languages { en }',
 '    access-policy Common/qa_request',
 '    cache-generation 1',
 '    customization-group Common/qa_request_logout',
 '    customization-key '+hash('model customization').slice(0,32),
 '    default-language en',
 '    eps-group Common/qa_request_eps',
 '    errormap-group Common/qa_request_errormap',
 '    framework-installation-group Common/qa_request_framework_installation',
 '    general-ui-group Common/qa_request_general_ui','}',''
].join('\n');
const generated=generatedGroups.join('')+generatedSet;
const all=owned+generated;

const peers=hash(hash('ltm')+' '+hash('saved')+' none')+' '+hash('network');
const snapshot=data=>'17.5.1.6 0.0.25 nominal Standalone '+hash(data)+' '+peers;
const change='studio-file107-request';
const {create:merge,remove:undo,missing}=request107;
const rows=pairedRows([change]);
const plan={format:2,change,undo,original:snapshot(base),changed:snapshot(base+all),untouched:hash(hash('')+hash('')+hash(base))};
const make=await builder();
const marker=(present,modules='apm,ltm')=>'STUDIO107 request '+modules+' '+(present?'PRESENT':'ABSENT')+' COMPLETE\n';

test('controller pins scope, exact declaration, four-step inverse and only the measured standalone profile',()=>{
 const fixture=requestLifecycleFixture();
 assert.equal(requestInventory(),fixture.inventory);
 assert.deepEqual(request107,{object:fixture.object,create:fixture.create,remove:fixture.remove,missing:requestCases()[2][1]});
 assert.equal(requestTrialScope,detachedLifecycleScope('request'));
 assert.deepEqual(pairedUndo(rows),undo.split('\n'));
 assert.equal(pairedRows([merge]),null);
 assert.equal(pairedRows([change,change]),null);
 assert.throws(()=>pairedShell([{...rows[0],merge:merge.trim()}]));
 assert.throws(()=>request107Guest('request'));
 assert.ok(pairedShell(rows).includes(requestPlanInventory()));
 assert.ok(pairedShell(rows).includes(request107Guest()));
 assert.ok(make('deploy',plan,rows).includes('request_submit_guard "$@" && send_line'));
 assert.throws(()=>make('deploy',{...plan,format:1},rows));
 assert.doesNotMatch(pairedShell(rows),/delete apm policy customization-group/);
 for(const present of [true,false]){
  assert.equal(pairedState(rows,marker(present),present),true);
  for(const other of ['asm,ltm','apm,asm,ltm','ltm','apm','apm,ltm,gtm'])
   assert.throws(()=>pairedState(rows,marker(present,other),present));
 }
 if(pairedFileFamilies.includes('request'))assert.equal(requirePaired107(rows),true);
 else assert.throws(()=>requirePaired107(rows));
 assert.throws(()=>qualifiedRequest(merge.trim(),undo));
 assert.throws(()=>qualifiedRequest(merge,undo.split('\n').reverse().join('\n')));
});

function program(action){
 const guest=make(action,plan,rows);
 const parts=guest.split('\nformat=2\n');
 assert.equal(parts.length,2);
 const mock=Array.from({length:4},(_,i)=>"'REJECTED 0100000"+(i+1)+":3'");
 const pin='4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2';
 assert.equal(parts[1].split(pin).length,2);
 return ('format=2\n'+parts[1])
  .replace(pin,hash('demo'))
  .replace(/^file107_missing=.*$/m,'file107_missing='+mock[0])
  .replace(/^request_missing=.*$/m,'request_missing=('+mock.join(' ')+')')
  .replaceAll('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c');
}
function scenario(name,steps){
 test(name,{skip},()=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio-request-guest-'));
  function run(action,commands,fault,status,events,held=false){
   const fields={base,owned,generated,provision,merge,missing,fault,commands,deletes:undo,all_delete:undo.split('\n').join(' '),
    before:plan.original,after:plan.changed,first:action==='rollback'?plan.changed:plan.original};
   const values=Object.entries(fields).map(([k,v])=>{
    assert.ok(!v.includes("'"));
    return k+"='"+v+"'";
   });
   const input=[...values,stub,program(action)+' <<< "$commands"',''].join('\n');
   const r=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',windowsHide:true,timeout:100000,
    env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
   assert.ifError(r.error);
   const context=[action,fault,r.status,r.stdout,r.stderr].join(' ');
   assert.equal(r.status,status,context);
   assert.equal(r.stderr,'',context);
   assert.equal(readFileSync(join(cwd,'events'),'utf8'),events,context);
   assert.deepEqual(readdirSync(cwd).sort(),held?['events','retained']:['events'],context);
   if(!status){
    const record=present=>Buffer.from(marker(present)).toString('base64');
    const output=['INFO fixture '+plan.untouched,record(action==='rollback')];
    if(action!=='inspect')output.push('READY');
    if(action==='deploy')output.push('APPLIED '+plan.changed,record(true),'REVERSIBLE');
    if(held)output.push('RETAINED');
    else if(action==='deploy'||action==='rollback')output.push('DETACHED','RESTORED');
    else output.push('CLOSED');
    assert.equal(r.stdout,output.join('\n')+'\n',context);
   }else assert.doesNotMatch(r.stdout,/RETAINED|RESTORED/);
  }
  try{steps(run)}finally{rmSync(cwd,{recursive:true,force:true})}
 });
}
scenario('inspection and review never merge, even when given an apply verb',run=>{
 run('inspect','','',0,'');
 run('review','CLOSE','',0,'1234NV');
 run('review','APPLY','',94,'1234NV');
});
scenario('retain and resume from independent guest, no removal on metadata, sibling, saved or inverse drift',run=>{
 run('deploy','APPLY\nRETAIN','',0,'1234NVVMI',true);
 for(const fault of ['metadata','namespace','local','group','saved','profile','network'])run('rollback','RESTORE',fault,82,'',true);
 run('rollback','RESTORE','inverse',84,'I',true);
 run('rollback','RESTORE','late',94,'II',true);
 run('rollback','RESTORE\nCONFIRM','',0,'IIX');
});
scenario('reject substituted files, reordered delete and every wrong absence check',run=>{
 for(const fault of ['payload','reordered'])run('deploy','APPLY',fault,85,'');
 for(const i of [1,2,3,4])run('deploy','APPLY','wrong'+i,85,'1234'.slice(0,i));
 run('deploy','APPLY','agent',85,'1234N');
 run('deploy','APPLY','tamper',85,'1234NV');
});
scenario('a generated customization object left after rollback withholds confirmation',run=>{
 run('deploy','APPLY\nRESTORE\nCONFIRM','residual',94,'1234NVVMIIX');
});
scenario('dropped controller before retention attempts the validated four-command inverse once',run=>{
 run('deploy','APPLY','',93,'1234NVVMIIX');
});

const stub=String.raw`
set -uo pipefail
mode=PTY
verb=
boot=fixture
: >events
digest(){ command sha256sum | cut -c1-64; }
scoped_ltm(){ printf ltm; }
sha256sum(){
 [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ "$fault" = saved ]];then printf drift;else printf saved;fi
}
mktemp(){ [[ "$*" = /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
sleep(){ [[ $1 = 2 ]]; }
snapshot(){ if [[ -f retained ]];then echo "$after";else echo "$before";fi; }
guard_submission(){
 if [[ $fault = payload ]];then forward=("$merge$merge");fi
 if [[ $fault = reordered ]];then reverse=(wrong wrong wrong wrong);fi
 [[ $(snapshot) = "$expected" ]]
}
wait_monitors(){ return 0; }
interactive_check(){
 local i
 if [[ -f retained ]];then
  [[ $# = 4 && "$*" = "$all_delete" ]] || return 1
  printf I >>events
  if [[ $fault = inverse ]];then echo INCONCLUSIVE;else echo CLEAN;fi
 else
  [[ $# = 1 ]] || return 1
  for i in 0 1 2 3;do
   [[ "$1" = "$(printf '%s\n' "$deletes" | sed -n "$((i+1))p")" ]] || continue
   printf '%d' $((i+1)) >>events
   if [[ $fault = wrong$((i+1)) ]];then echo CLEAN;else echo "REJECTED 0100000$((i+1)):3";fi
   return 0
  done
  return 1
 fi
}
commit_plan(){
 [[ -f retained ]] || return 1
 if [[ $fault = late ]];then fault=metadata;fi
 request_submit_guard "$@" || return 1
 printf X >>events
 rm -- retained || return 1
 echo CLEAN
}
timeout(){ [[ "$1 $2 $3 $4" = "-k 1 30 tmsh" ]] || return 1; shift 4; tmsh "$@"; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level')
   printf '%s' "$provision"
   if [[ $fault = profile ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive')
   if [[ $fault = network ]];then printf drift;else printf network;fi ;;
  '-q -c cd /Common; list apm policy access-policy; list apm policy policy-item; list apm policy agent ending-reject')
   if [[ -f retained && $fault != local ]];then printf '%s' "$owned" | sed 's,Common/,,g';fi ;;
  '-q -c cd /; list apm policy access-policy recursive; list apm policy policy-item recursive; list apm policy agent ending-reject recursive')
   if [[ -f retained ]];then printf '%s' "$owned";fi
   if [[ $fault = namespace ]];then echo 'apm policy access-policy Common/other { }';fi ;;
  '-q -c cd /; list recursive')
   printf '%s' "$base"
   if [[ -f retained ]];then
    printf '%s' "$owned"
    if [[ $fault = metadata ]];then printf '%s' "$generated" | sed 's/size 120/size 130/'
    elif [[ $fault != group ]];then printf '%s' "$generated";fi
   elif [[ $fault = residual ]] && grep -q X events;then printf '%s' "$generated";fi ;;
  '-q load sys config verify merge file '*)
   if cmp -s "$8" <(printf '%s' "$missing");then
    printf N >>events
    if [[ $fault = agent ]];then echo "Validating configuration... $8";return 0;fi
    echo '01020036:3: missing ancillary agent'
    return 1
   fi
   cmp -s "$8" <(printf '%s' "$merge") || return 1
   printf V >>events
   if [[ $fault = tamper ]];then printf wrong >>"$8";fi
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   [[ ! -e retained ]] && cmp -s "$7" <(printf '%s' "$merge") || return 1
   printf M >>events; : >retained
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
`;
