// Only local synthetic shell fixtures. No guest, controller or appliance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {file107Guest} from '../lib/file107-guest.mjs';
import {rule107,ruleInventory} from '../lib/rule107-inventory.mjs';
import {fixedTemplate107,templateInventory} from '../lib/template107.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const cases=[['rule',rule107.key,rule107.merge],['template','sys application template /Common/qa_template',fixedTemplate107]];
const script=file107Guest();
test('the fixed merge helper has exactly two pinned payloads and no provision or save path',()=>{
 assert.throws(()=>file107Guest('rule'),/SCOPE/);
 const bodies=[...script.matchAll(/^   payload=(\S+) ;;/gm)].map(m=>Buffer.from(m[1],'base64').toString());
 assert.deepEqual(bodies,cases.map(([, ,s])=>s));
 for(const body of bodies)assert.ok(script.includes('wanted='+createHash('sha256').update(body).digest('hex')));
 assert.doesNotMatch(script,/save sys config|submit cli transaction|modify sys provision|\beval\b/);
});

const stub=`
set -o pipefail
phase=original
original='17.5.1.6 0.0.25 nominal Standalone base'
first=$original
expected=$original
forward=("$declaration")
reverse=("delete $object")
file107_missing='REJECTED 01020036:3'
digest(){ sha256sum | cut -c1-64; }
mktemp(){ [[ "$*" = /var/tmp/studio.XXXXXXXX && $fault != temporary ]] && command mktemp ./studio.XXXXXXXX; }
guard_submission(){ [[ ! -e drift && $fault != locked ]]; }
check_scoped_phase(){
 [[ "$1" = original && ! -e scoped && $fault != collision ]] || return 1
 if [[ $fault = inventory* ]];then
  local running
  running=$(printf '%s' "$root_inventory" | digest) && empty_objects
 fi
}
interactive_check(){
 [[ $# = 1 && "$1" = "delete $object" ]] || return 1
 echo control >>events
 case "$fault" in
  missing) echo CLEAN ;;
  another) echo 'REJECTED 01020066:3' ;;
  check) return 1 ;;
  *) echo 'REJECTED 01020036:3' ;;
 esac
}
tmsh(){
 if [[ $# = 3 && $1 = -q && $2 = -c && $3 = 'cd /; list recursive' ]];then
  printf '%s' "$root_inventory"
  if [[ $fault = inventory-drift && $verb = APPLY ]];then echo 'sys db changed { }';fi
  return 0
 fi
 if [[ $paired_kind = template && $# = 3 && $1 = -q && $2 = -c && $3 = 'cd /; list sys application template recursive' ]];then
  printf '%s' "$templates"
  if [[ $fault = inventory-template-drift && $verb = APPLY ]];then echo 'sys application template Common/extra { }';fi
  [[ $fault != inventory-template-error ]]
  return
 fi
 local f=\${!#}
 [[ -f "$f" && "$f" = ./studio.* ]] && cmp -s "$f" expected || return 1
 if [[ "$*" = "-q load sys config verify merge file $f" ]];then
  echo verify >>events
  case "$fault" in
   invalid) return 1 ;;
   warning) echo 'Warning' ;;
   unrecognized) echo unexpected;return ;;
   path) echo 'Validating configuration... unrelated';return ;;
   tamper) echo changed >>"$f" ;;
   scoped) touch scoped ;;
   snapshot) touch drift ;;
   late) if [[ "$verb" = APPLY ]];then touch drift;fi ;;
   late-scoped) if [[ "$verb" = APPLY ]];then touch scoped;fi ;;
   late-file) if [[ "$verb" = APPLY ]];then echo changed >>"$f";fi ;;
  esac
  echo "Validating configuration... $f"
 elif [[ "$*" = "-q load sys config merge file $f" ]];then
  echo apply >>events
  case "$fault" in
   failed) return 1 ;;
   output) echo unexpected ;;
   applied-warning) echo WARNING ;;
   verify-only) echo "Validating configuration... $f" ;;
   wrong-path) echo "Loading configuration... unrelated" ;;
   loading) echo "Loading configuration... $f" ;;
  esac
 else return 1;fi
}
case "$fault" in
 family) paired_kind=other ;;
 inverse) reverse=('delete ltm rule all') ;;
 multiple) forward+=(extra) ;;
 malformed) forward[0]+=' ' ;;
 extra) reverse+=(extra) ;;
 object) object=unknown ;;
 code) file107_missing=CLEAN ;;
 boot) first=drift ;;
 phase) phase=changed ;;
esac
if [[ $fault != skipped ]];then file107_preflight || exit 10;fi
if [[ $action = review && $fault != force ]];then exit 0;fi
verb=APPLY
case "$fault" in
 force) action=deploy ;;
 wait) touch scoped ;;
 swapped) forward[0]+=' ' ;;
 verb) verb=CLOSE ;;
esac
file107_apply || exit 11
if file107_apply;then exit 12;fi
exit 0
`;
function run([paired_kind,object,declaration],action,fault,code,events){
 const cwd=mkdtempSync(join(tmpdir(),'studio-file107-'));
 try{
  const projection=paired_kind==='rule'?ruleInventory():templateInventory();
  const guest=projection.replace('/usr/bin/python -E -S -B -c',(process.platform==='win32'?'python':'python3')+' -E -S -B -c');
  writeFileSync(join(cwd,'guest.sh'),guest+'\n'+script+'\n'+stub);
  writeFileSync(join(cwd,'expected'),declaration);
  let baseline='sys global-settings {\n    hostname lab.invalid\n}\n';
  let templates='sys application template Common/other {\n    description sibling\n}\n';
  if(fault==='inventory-present'){
   if(paired_kind==='template')templates+=declaration.replace(' /Common/',' Common/');
   else baseline+=declaration;
  }
  const template_scoped_base=createHash('sha256').update(templates).digest('hex');
  const env={...process.env,paired_kind,object,declaration,action,fault,root_inventory:baseline,templates,template_scoped_base,MSYS2_ARG_CONV_EXCL:'*'};
  const result=spawnSync(bash,['--noprofile','--norc','guest.sh'],{cwd,env,encoding:'utf8',windowsHide:true,timeout:15000});
  assert.ifError(result.error);
  assert.equal(result.status,code,fault+' '+result.stderr);
  assert.equal(result.stdout+result.stderr,'');
  const log=join(cwd,'events');
  assert.equal(existsSync(log)?readFileSync(log,'utf8').trim().split('\n').join(' '):'',events,fault);
  assert.deepEqual(readdirSync(cwd).filter(n=>n.startsWith('studio.')),[]);
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
for(const entry of cases)test(entry[0]+' revalidates the same bytes on APPLY and cannot repeat the write',{skip},()=>{
 run(entry,'review','',0,'control verify');
 run(entry,'deploy','',0,'control verify verify apply');
 run(entry,'deploy','loading',0,'control verify verify apply');
 run(entry,'review','force',11,'control verify');
 run(entry,'deploy','skipped',11,'');
 run(entry,'rollback','',10,'');
});
for(const entry of cases)test(entry[0]+' projection excludes existing objects and unrelated changes',{skip},()=>{
 run(entry,'deploy','inventory',0,'control verify verify apply');
 run(entry,'deploy','inventory-present',10,'');
 run(entry,'deploy','inventory-drift',11,'control verify');
});
test('wrong scope, control or inventory prevent staging',{skip},()=>{
 for(const fault of ['family','inverse','multiple','malformed','extra','object','code','boot','phase','locked','collision'])
  run(cases[0],'deploy',fault,10,'');
 for(const fault of ['missing','another','check','temporary'])run(cases[1],'deploy',fault,10,'control');
});
test('template namespace must be readable and unchanged independently of root',{skip},()=>{
 run(cases[1],'deploy','inventory-template-error',10,'');
 run(cases[1],'deploy','inventory-template-drift',11,'control verify');
});
test('unknown validation, content changes or drift cannot dispatch a merge',{skip},()=>{
 for(const fault of ['invalid','warning','unrecognized','path','tamper','scoped','snapshot'])
  run(cases[0],'deploy',fault,10,'control verify');
 for(const fault of ['verb','swapped','wait'])run(cases[1],'deploy',fault,11,'control verify');
 for(const fault of ['late','late-scoped','late-file'])run(cases[1],'deploy',fault,11,'control verify verify');
});
test('an unconfirmed submit is never retried or reported as restored',{skip},()=>{
 for(const fault of ['output','applied-warning','failed','verify-only','wrong-path'])
  run(cases[0],'deploy',fault,11,'control verify verify apply');
});
