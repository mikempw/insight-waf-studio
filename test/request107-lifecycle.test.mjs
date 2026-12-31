// Local-only synthetic protocol tests. No SSH, grant installation, device,
// or write-capable transport. Unknown TMOS defaults must stop these guards.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {requestCases} from './request107.mjs';
import {requestCopyScope,requestCopyTarget} from './module106-grant.mjs';
import {requestLifecycleScope,requestLifecycleFixture,requestInventory} from './request107-lifecycle.mjs';
import {detachedLifecycleScope,detachedLifecycleProgram} from './detached107-lifecycle.mjs';

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const refs=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),
 running:hash('original'+i),boot:hash('boot'+i),saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
const prior='apm policy access-policy Common/other {\n    type access-policy\n}\n';
const base='sys global-settings {\n    hostname apm.invalid\n}\n'+prior;
const copy=i=>({...refs[i],modules:'apm,ltm',running:hash(base),boot:hash('temp'+i),point:hash('point-copy'+i),
 config:hash('config-copy'+i),saved:i?refs[1].saved:hash('saved-apm'),disposableCopy:true});
const fixture=requestLifecycleScope(),step='request-lifecycle';
const {create,remove,inventory}=requestLifecycleFixture();
const grant=(side,ref)=>({scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references:refs,
 moduleTrial:ref,wizardFixture:requestCopyScope(side,step,ref,fixture)});
for(const [i,side] of ['1','2'].entries()){
 test('per-request slot '+side+' requires its exact APM copy and a separate grant',()=>{
  const ref=copy(i),trial=grant(side,ref);
  assert.equal(fixture,detachedLifecycleScope('request'));
  assert.deepEqual(requestCopyTarget(trial,side,step,fixture),ref);
  assert.throws(()=>requestCopyTarget(trial,side,'request-survey',fixture));
  assert.throws(()=>requestCopyTarget({...trial,moduleWorker:{}},side,step,fixture));
  assert.throws(()=>requestCopyTarget(trial,side,step,hash('different fixture')));
  assert.throws(()=>requestCopyScope(side,step,refs[i],fixture));
  for(const patch of [{modules:'asm,ltm'},{modules:'apm,asm,ltm'},{disposableCopy:false},{name:'unrelated'}]){
   assert.throws(()=>requestCopyScope(side,step,{...ref,...patch},fixture));
   assert.throws(()=>detachedLifecycleProgram({...ref,...patch},'request'));
  }
  for(const patch of [{point:refs[i].point},{boot:refs[1-i].boot},{config:refs[i].config},{target:refs[1-i].target},
   ...(i?[{saved:hash('other')}]:[])]){
   assert.throws(()=>requestCopyTarget(grant(side,{...ref,...patch}),side,step,fixture));
  }
  const code=detachedLifecycleProgram(ref,'request');
  assert.equal(create,requestCases().at(-1)[1]);
  assert.deepEqual(remove.split('\n'),['delete apm policy access-policy /Common/qa_request',
   'delete apm policy policy-item /Common/qa_request_start','delete apm policy policy-item /Common/qa_request_reject',
   'delete apm policy agent ending-reject /Common/qa_request_reject_ag']);
  assert.equal(inventory,requestInventory());
  assert.doesNotMatch(code,/delete apm policy customization-group/);
  assert.ok(code.includes(inventory)&&code.includes('(( $# == 4 ))'));
  assert.ok(code.includes('guard_submission "$@" && send_line'));
  assert.ok(code.includes('payload='+Buffer.from(create).toString('base64')));
  assert.ok(code.includes(Buffer.from(requestCases()[2][1]).toString('base64')));
  assert.ok(!code.includes(Buffer.from(requestCases()[1][1]).toString('base64')));
  assert.doesNotMatch(code,/modify sys provision|save sys config|load sys config replace|modify ltm virtual|create apm profile|delete .* all$/m);
  if(!skip){
   const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:code,windowsHide:true,encoding:'utf8',timeout:10000});
   assert.ifError(result.error);
   assert.equal(result.status,0,result.stderr);
  }
 });
}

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
const principalPin='4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2';
assert.equal(inventory.split(principalPin).length,2);
const mockInventory=inventory.replace(principalPin,hash('demo'));
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const program=detachedLifecycleProgram(copy(1),'request');
const assignments=program.slice(program.indexOf('\nboot='),program.indexOf('\n# Restricted to the two fixed priority commands'));
const fragment=program.slice(program.indexOf(inventory)).replace(inventory,mockInventory).replaceAll('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c');
function run(fault,status,events){
 assert.ok(assignments.startsWith('\nboot=')&&assignments.endsWith("combined='MERGE_ONLY'"));
 assert.ok(fragment.startsWith('levels(){')&&!fragment.includes('/bin/script'));
 const cwd=mkdtempSync(join(tmpdir(),'studio-request107-'));
 const values={base,prior_data:prior,owned,generated,provision,fault,body:create,missingBody:requestCases()[2][1],postHash:hash(base+all),savedFixture:'saved1'};
 try{
  const input=[assignments,...Object.entries(values).map(([name,value])=>name+'='+quote(value)),stub,fragment].join('\n')+'\n';
  const result=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',timeout:75000,
   env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},windowsHide:true});
  assert.ifError(result.error);
  assert.equal(result.status,status,fault+' '+result.stdout+' '+result.stderr);
  assert.equal(result.stderr,'');
  assert.equal(readFileSync(join(cwd,'events'),'utf8'),events);
  assert.deepEqual(readdirSync(cwd).sort(),events.endsWith('I')||events.endsWith('M')?['events','retained']:['events']);
  if(!status)assert.equal(result.stdout,['MISSING REJECTED 01020036:3','MISSING_1 REJECTED 01020036:3',
   'MISSING_2 REJECTED 01020036:3','MISSING_3 REJECTED 01020036:3','MISSING_AGENT REJECTED 01020036:3',
   'READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED',''].join('\n'));
  else assert.doesNotMatch(result.stdout,/RESTORED/);
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
test('the disconnected graph is read back before its four-step post-state inverse and removal',{skip},()=>{
 run('',0,'PSRANVMIX');
});

test('no merge on a partial listing, wrong module profile, name collision or failed negative control',{skip},()=>{
 for(const fault of ['partial','extra','collision'])run(fault,81,'');
 run('absence',82,'PSRA');
 for(const fault of ['warning','missing-agent'])run(fault,84,'PSRAN');
 run('tamper',86,'PSRANV');
});
test('the post-state inverse is withheld when a saved file or a namespace changes',{skip},()=>{
 for(const fault of ['saved','namespace','local','sibling'])run(fault,87,'PSRANVM');
});
test('no delete after a bad inverse, late drift or unexpected supervisor permit',{skip},()=>{
 for(const fault of ['inverse','late','metadata'])run(fault,88,'PSRANVMI');
 run('permit',89,'PSRANVMI');
});
test('a leftover sibling prevents a restoration receipt after both submits',{skip},()=>{
 run('leftover',90,'PSRANVMIX');
 run('residual',90,'PSRANVMIX');
});

test('projection rejects a different graph, hidden reference, unknown field, partial read or duplicate',()=>{
 const code=mockInventory.split("/usr/bin/python -E -S -B -c '")[1].split("' \"$1\" \"$2\"")[0];
 const project=(input,mode='retained',view='root')=>{
  const child=spawnSync(win?'python':'python3',['-E','-S','-B','-c',code,view,mode],{input,windowsHide:true,encoding:'utf8',timeout:8000});
  assert.ifError(child.error);
  return child;
 };
 assert.equal(project(base+all).stdout,hash(base)+' '+hash(all)+' '+hash(base+all));
 assert.equal(project(base,'empty').stdout,hash(base)+' '+hash('')+' '+hash(base));
 assert.equal(project((prior+owned).replaceAll('Common/',''),'retained','local').status,0);
 assert.equal(project(prior+owned,'retained','namespace').status,0);
 for(const mutation of [owned.slice(0,-1),owned+owned,owned.replace('type ending-reject','type ending-allow'),
  owned.replace('next-item Common/qa_request_reject','next-item Common/unrelated'),owned.replace('default-ending','unused'),
  owned.replace('type per-rq-policy','type per-rq-policy\n    generation 2'),
  owned.replace('caption Start','caption Start\n    caption Start'),owned.replace('type per-rq-policy','type access-policy'),
  owned+'ltm virtual Common/qa_vip {\n    per-flow-request-access-policy Common/qa_request\n}\n',
  owned.replace('    item-type ending','    item-type starting'),owned.replace('caption Reject','caption Allow')]){
  const bad=project(base+mutation+generated);
  assert.notEqual(bad.status,0);
  assert.equal(bad.stdout,'');
 }
 assert.notEqual(project(base+all,'empty').status,0);
 assert.notEqual(project(base+owned).status,0);
 assert.notEqual(project(prior+all,'retained','namespace').status,0);
 const perRequest='    per-req-policy-properties {\n        Common/qa_request { }\n    }\n';
 assert.notEqual(project(base+all.replace(perRequest,'')).status,0);
 assert.notEqual(project(base+all.replace(perRequest,perRequest.replace('Common/qa_request','Common/unrelated'))).status,0);
 assert.equal(project(base+generated+owned).stdout,hash(base)+' '+hash(generated+owned)+' '+hash(base+generated+owned));
 for(const part of [...generatedGroups,generatedSet]){
  assert.notEqual(project(base+part,'empty').status,0);
  assert.notEqual(project(base+all.replace(part,'')).status,0);
  assert.notEqual(project(base+all+part).status,0);
 }
 for(const [from,to] of [
  ['SHA1:01:','SHA1:0x:'],['SHA1:01:','SHA1:01:0'],['size 120','size 12A'],
  ['mode 33188','mode 33189'],['revision 1','revision 2'],['source Common/standard','source Common/other'],
  ['created-by demo','created-by other'],['updated-by demo','updated-by other'],
  ['2026-01-14:15:48:17','2026-13-14:15:48:17'],['2026-01-14:15:48:18','2026-01-14:15:48:60'],
  ['type eps','type logout'],['type general-ui','type general_ui'],['type framework-installation','type framework'],
  ['accept-languages { en }','accept-languages { en de }'],['default-language en','default-language de'],
  ['customization-key ','customization-key z'],['cache-generation 1','cache-generation 2'],
  ['accept-languages { en }\n    access-policy Common/qa_request','accept-languages { en access-policy Common/qa_request }'],
  ['cache-generation 1','cache-generation 1\n    cache-generation 1'],
  ['access-policy Common/qa_request','access-policy Common/other'],
  ['customization-group Common/qa_request_logout','customization-group Common/qa_request_eps'],
  ['eps-group Common/qa_request_eps','eps-group Common/other'],
  ['errormap-group Common/qa_request_errormap','errormap-group Other/qa_request_errormap'],
  ['framework-installation-group Common/qa_request_framework_installation','framework-installation-group Common/other'],
  ['general-ui-group Common/qa_request_general_ui','general-ui-group Common/other'],
  ['    size 120','    unexpected property\n    size 120']
 ]){
  const bad=generated.replace(from,to);
  assert.notEqual(bad,generated);
  const output=project(base+owned+bad);
  assert.notEqual(output.status,0,from);
  assert.equal(output.stdout,'');
  assert.equal(output.stderr,'');
 }
 assert.notEqual(project(base+owned,'retained','local').status,0);
});

const stub=String.raw`
set -uo pipefail
if [[ $fault = permit ]];then exec 3< <(printf 'SUBMIT CREATE\nSUBMIT CREATE\n') 4>&1
else exec 3< <(printf 'SUBMIT CREATE\nSUBMIT DELETE\n') 4>&1;fi
: >events
mode=PTY
first="17.5.1.6 0.0.25 nominal Standalone $running ltm network"
digest(){ command sha256sum | cut -c1-64; }
sha256sum(){
 [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ -e retained && $fault = saved ]];then printf other;else printf '%s' "$savedFixture";fi
}
mktemp(){ [[ "$*" = /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
check_lock(){ return 0; }
sleep(){ return 0; }
snapshot(){
 if [[ -f retained ]];then echo "17.5.1.6 0.0.25 nominal Standalone $postHash ltm network"
 else echo "$first";fi
}
guard_snapshot(){ same "$expected"; }
timeout(){
 [[ $# = 7 && "$1 $2 $3 $4" = '-k 1 30 tmsh' ]] || return 1
 shift 4;tmsh "$@"
}
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level')
   printf '%s' "$provision"
   if [[ $fault = extra ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
  '-q -c cd /Common; list apm policy access-policy; list apm policy policy-item; list apm policy agent ending-reject')
   printf '%s' "$prior_data" | sed 's,Common/,,g'
   if [[ -f retained && $fault != local ]];then printf '%s' "$owned" | sed 's,Common/,,g';fi ;;
  '-q -c cd /; list apm policy access-policy recursive; list apm policy policy-item recursive; list apm policy agent ending-reject recursive')
   printf '%s' "$prior_data"
   if [[ $fault = partial ]];then return 1;fi
   if [[ -f retained ]];then
    printf '%s' "$owned"
    if [[ $fault = namespace ]];then echo 'apm policy access-policy Common/changed { }';fi
   fi ;;
  '-q -c cd /; list recursive')
   printf '%s' "$base"
   if [[ $fault = collision ]];then echo 'apm policy access-policy Common/QA_REQUEST { }';fi
   if [[ -f retained ]];then
    if [[ $fault = branch ]];then printf '%s' "$owned" | sed 's/next-item Common\/qa_request_reject/next-item Common\/other/'
    elif [[ $fault = agent ]];then printf '%s' "$owned" | sed 's/type ending-reject/type ending-allow/'
    else printf '%s' "$owned";fi
    if [[ $fault = metadata ]] && grep -q I events;then printf '%s' "$generated" | sed 's/size 120/size 130/'
    else printf '%s' "$generated";fi
    if [[ $fault = referenced ]];then echo 'apm profile access Common/qa_request_access { }';fi
    if [[ $fault = sibling ]];then echo 'sys feature sibling { }';fi
    if [[ $fault = late ]] && grep -q I events;then echo 'sys feature drift { }';fi
   elif [[ $fault = leftover ]] && grep -q X events;then echo 'sys feature drift { }'
   elif [[ $fault = residual ]] && grep -q X events;then printf '%s' "$generated";fi ;;
  '-q load sys config verify merge file '*)
   if cmp -s "$8" <(printf '%s' "$missingBody");then
    printf N >>events
    if [[ $fault = missing-agent ]];then echo "Validating configuration... $8";return 0;fi
    if [[ $fault = warning ]];then echo 'WARNING: synthetic';fi
    echo '01020036:3: missing test dependency'
    return 1
   fi
   cmp -s "$8" <(printf '%s' "$body") || return 1
   printf V >>events
   if [[ $fault = tamper ]];then printf wrong >>"$8";fi
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   [[ ! -e retained ]] && cmp -s "$7" <(printf '%s' "$body") || return 1
   printf M >>events; : >retained
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
interactive_check(){
 if [[ ! -e retained && $# = 1 ]];then
  case "$1" in
   "$remove") printf P >>events ;;
   "$next_remove") printf S >>events ;;
   "$third_remove") printf R >>events ;;
   "$last_remove") printf A >>events; if [[ $fault = absence ]];then echo CLEAN;return;fi ;;
   *) return 1 ;;
  esac
  echo 'REJECTED 01020036:3'
 elif [[ -e retained && $# = 4 && "$1" = "$remove" && "$2" = "$next_remove" &&
         "$3" = "$third_remove" && "$4" = "$last_remove" ]];then
  printf I >>events
  if [[ $fault = inverse ]];then echo INCONCLUSIVE;else echo CLEAN;fi
 else return 1;fi
}
commit_detached(){
 [[ $# = 4 && "$1" = "$remove" && "$2" = "$next_remove" && "$3" = "$third_remove" && "$4" = "$last_remove" && -f retained ]] &&
 guard_submission "$@" || return 1
 printf X >>events;rm -- retained;echo CLEAN
}
`;
