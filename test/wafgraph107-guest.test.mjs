// Synthetic shell only. Source the fixed guest tail with mocked TMSH,
// exports, journal verbs, lock and clock. No credential or device access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,readdirSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {splitWaf107} from './waf107-split.mjs';
const {detached,service}=splitWaf107();
const get=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guest=get('../lib/wafgraph107-guest.sh').replaceAll('/var/tmp/','./');
const projection=get('../lib/wafgraph107-projection.sh');
const selectors=['list ltm profile server-ssl /Common/qa_guard_tls defaults-from',
 'list ltm policy /Common/qa_enforce','list ltm node /Common/qa_a address','list ltm node /Common/qa_b address',
 'list ltm pool /Common/qa_pool','list ltm pool /Common/qa_pool load-balancing-mode','list ltm virtual /Common/qa_service'];
const view=service.change.replace(' load-balancing-mode round-robin }',' }\nltm pool /Common/qa_pool { load-balancing-mode round-robin }')
 .replaceAll('/Common/','').replaceAll(':8443',':pcsync-https').replace(':80 ',':http ')
 .replace('controls {','status published last-modified 2026-12-01:11:00:17 controls {')
 .replace('asm enable','asm request enable').replace('profiles {','profiles { ASM_qa_guard { }');
assert.doesNotMatch(guest,/\/var\/tmp/);
const script=String.raw`
set -o pipefail
umask 077
mode=PTY
boot=$(printf 'a%.0s' {1..64})
approved_boot=$boot
digest(){ sha256sum | awk '{print $1}'; }
guard_submission(){ [[ $fault != lock ]] && same "$expected"; }
sleep(){ :; }
action=$1
fault=$2
waft_fixture(){
 echo 'sys global-settings {'
 echo '    hostname lab.example.invalid'
 echo '}'
 if [[ -e policy ]];then
  echo 'asm policy Common/qa_guard {'
  echo '    active'
  echo '}'
  if [[ $fault = foreign ]];then echo 'sys unexpected Common/foreign { }';fi
  if [[ $fault = duplicate ]];then echo 'asm policy Common/qa_guard { }';fi
 fi
 if [[ -e service ]];then
  for key in 'ltm virtual Common/qa_service' 'ltm policy Common/qa_enforce' 'ltm pool Common/qa_pool' 'ltm profile server-ssl Common/qa_guard_tls' 'ltm node Common/qa_a' 'ltm node Common/qa_b' 'ltm virtual-address Common/198.51.100.91';do
   echo "$key { }"
  done
 fi
 if [[ -e bot ]];then echo 'security bot-defense asm-profile Common/ASM_qa_guard { }';fi
 if [[ -e drift ]];then echo 'ltm rule Common/other { }';fi
}
snapshot(){
 local root
 root=$(waft_fixture | digest) || return 1
 printf '17.5.1.6 0.0.25 nominal Standalone %s %s %s\n' "$root" "$boot" "$boot"
}
sha256sum(){
 if [[ "$1" = /config/bigip.conf ]];then
  if [[ $fault = saved && -e policy ]];then echo altered;else echo saved;fi
 else command sha256sum "$@";fi
}
check_export(){
 [[ -f policy && $fault != export && "$1" = "$mode_now" ]] || return 1
 echo EXPORT >>audit
 if [[ $fault = identity && -e service ]];then echo changed | digest;else echo valid | digest;fi
 if [[ $fault = drift ]];then touch drift;fi
 if [[ $fault = unstable ]];then touch flip;fi
}
timeout(){
 [[ $1 = -k && $2 = 2 ]] || return 1
 case "$3 $4" in
  '35 tmsh') shift 4;tmsh "$@";;
  '40 python3')
   if [[ $fault = silent ]];then cat >/dev/null;return 0;fi
   shift 4;command python3 "$@";;
  *) return 1;;
 esac
}
interactive_check(){
 if [[ $# = 6 ]];then
  [[ -e service && -e policy && "$*" = "%{remove_service[*]}" ]] || return 1
  echo SERVICE_INVERSE >>audit
  if [[ $fault = inverse-service ]];then echo REJECTED;else echo CLEAN;fi
  return 0
 fi
 [[ ! -e service ]] || return 1
 [[ -e policy && $# = 1 && "$1" = 'delete asm policy /Common/qa_guard' ]] || return 1
 echo INVERSE >>audit
 if [[ $fault = inverse ]];then echo REJECTED;else echo CLEAN;fi
}
tmsh(){
 case "$*" in
  '-q list cm device one-line') echo 'cm device fixture { }';;
  '-q show sys mcp-state') echo full-config-load-succeed;;
  '-q list sys provision level')
   printf 'sys provision asm {\n    level nominal\n}\nsys provision ltm {\n    level nominal\n}\n'
   echo 'sys provision apm {'
   if [[ $fault = apm ]];then echo '    level nominal';else echo '    level none';fi
   echo '}' ;;
  '-q -c cd /; list net vlan recursive;'*) if [[ $fault = network ]];then echo 'net vlan Common/other { }';fi ;;
  '-q -c cd /; list recursive') waft_fixture ;;
  "-q -c $selectors")
   [[ -e service ]] || return 1
   echo PROJECTED >>audit
   case $fault in
    projection) sed 's/round-robin/ratio-member/' <<<"$view";;
    no-mode) sed '/load-balancing-mode/d' <<<"$view";;
    wrong-generated) sed 's/ASM_qa_guard/ASM_other/' <<<"$view";;
    draft) sed 's/status published/status draft/' <<<"$view";;
    *) printf '%s\n' "$view";;
   esac;;
  '-q list asm policy') if [[ -e policy || $fault = exists ]];then echo 'asm policy qa_guard { }';fi ;;
  '-q -c list asm policy /Common/qa_guard') [[ -e policy ]] && echo 'asm policy qa_guard { }' ;;
  '-q list asm policy /Common/qa_guard blocking-mode')
   [[ -e policy ]] || return 1
   if [[ -e flip ]];then echo fail;else printf 'asm policy qa_guard {\n    blocking-mode %s\n}\n' "$mode_now";fi ;;
  '-q load sys config verify merge file '*)
   if [[ -e policy ]];then
    [[ $(digest <"$8") = "$service_hash" && ! -e service && $fault != service-verify ]] || return 1
    echo CHECKED >>audit
    return
   fi
   [[ $(digest <"$8") = "$declaration" && ! -e policy ]] || return 1
   echo VERIFIED >>audit
   if [[ $fault = verify ]];then echo warning;fi ;;
  '-q load sys config merge file '*)
   [[ $(digest <"$7") = "$service_hash" && ! -e service && -e policy ]] || return 1
   echo ATTACHED >>audit
   touch service
   if [[ $fault = lost-attach ]];then return 1;fi;;
  '-q -c delete ltm virtual '*)
   local cmd undo=''
   for cmd in "%{remove_service[@]}";do undo+="$cmd; ";done
   [[ "$3" = "$undo" && -e service && -e policy ]] || return 1
   echo DETACHED >>audit
   rm service
   if [[ $fault = lost-detach ]];then return 1;fi;;
  "-q -c $create")
   [[ ! -e policy && $action = deploy ]] || return 1
   echo CREATED >>audit
   touch policy bot
   if [[ $fault = lost-create ]];then return 1;fi ;;
  '-q delete asm policy /Common/qa_guard')
   [[ -e policy ]] || return 1
   echo DELETED >>audit
   rm policy || return 1
   if [[ $fault != residue ]];then rm bot || return 1;fi
   if [[ $fault = lost-delete ]];then return 1;fi ;;
  *) exit 111;;
 esac
}
mode_now=disabled
if [[ $fault = blocking ]];then mode_now=enabled;fi
original=$(snapshot)
saved=$(echo saved | digest)
if [[ $action = rollback ]];then
 touch policy bot
 parent_root=$(waft_fixture | digest)
 identity=$(echo valid | digest)
 touch service
 changed=$(snapshot)
 if [[ $fault = stale ]];then touch drift;fi
fi
first=$(snapshot)
`.replaceAll('%{','${');
function simulate(action,fault,verbs){
 const cwd=mkdtempSync(join(tmpdir(),'wafgraph107-'));
 try{
  writeFileSync(join(cwd,'audit'),'');
  const settings=["create='"+detached.change+"'","remove='"+detached.rollback+"'",
   "selectors='"+selectors.join('; ')+"'","view='"+view.trimEnd()+"'",projection,
   'declaration='+hash(detached.declaration),'payload='+Buffer.from(detached.declaration).toString('base64'),
   'service_payload='+Buffer.from(service.change).toString('base64'),'service_hash='+hash(service.change),
   'remove_service=('+service.rollback.split('\n').map(s=>"'"+s+"'").join(' ')+')'].join('\n');
  const result=spawnSync('/bin/bash',['--noprofile','--norc','-c',script+'\n'+settings+'\n'+guest,'fixture',action,fault],
   {cwd,encoding:'utf8',timeout:12000,env:{PATH:'/usr/bin:/bin'},input:verbs});
  assert.ifError(result.error);
  assert.ok(!readdirSync(cwd).some(f=>f.startsWith('studio-guard')));
  const events=readFileSync(join(cwd,'audit'),'utf8').trim().split('\n');
  const count=event=>events.filter(e=>e===event).length;
  assert.ok(count('CREATED')<=1&&count('DELETED')<=1&&count('ATTACHED')<=1&&count('DETACHED')<=1);
  return {...result,events,count,service:existsSync(join(cwd,'service')),policy:existsSync(join(cwd,'policy')),bot:existsSync(join(cwd,'bot'))};
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
const options={skip:process.platform!=='linux'&&'Requires Linux file ownership checks'};
const keep='APPLY\nATTACH\nRETAIN\n',restore='RESTORE\nCONFIRM\n';
test('synthetic split review, attach, automatic reversal and explicit reversal',options,()=>{
 for(const [action,verbs,end] of [['inspect','','CLOSED'],['review','CLOSE\n','CLOSED'],
  ['deploy',keep,'RETAINED'],['deploy','APPLY\nATTACH\n'+restore,'RESTORED'],['rollback',restore,'RESTORED']]){
  const r=simulate(action,'ok',verbs);
  assert.equal(r.status,0,action+' '+r.stderr+r.stdout+r.events);
  assert.equal(r.stdout.trim().split('\n').at(-1),end);
  for(const key of ['policy','service','bot'])assert.equal(r[key],end==='RETAINED');
  if(action==='deploy'){
   assert.ok(r.count('PROJECTED')>=2);
   assert.match(r.stdout,/ATTACH_READY\nAPPLIED /);
   assert.ok(r.events.indexOf('INVERSE')<r.events.indexOf('ATTACHED'));
   assert.ok(r.events.indexOf('SERVICE_INVERSE')>r.events.indexOf('ATTACHED'));
  }else assert.equal(r.count('ATTACHED'),0);
  if(end==='RESTORED')assert.ok(r.events.indexOf('DETACHED')<r.events.indexOf('DELETED'));
 }
});
test('substitutions, disconnects, residue and uncertain deletes never qualify',options,()=>{
 for(const fault of ['exists','verify','network','apm','lock','saved','foreign','duplicate','export','unstable',
  'inverse','blocking','drift','residue','lost-create','service-verify','lost-attach','projection','no-mode','silent',
  'wrong-generated','draft','identity','inverse-service','lost-detach','lost-delete']){
  const r=simulate('deploy',fault,'APPLY\nATTACH\n'+restore);
  assert.notEqual(r.status,0,fault);
  assert.doesNotMatch(r.stdout,/RESTORED|RETAINED/,fault);
  if(['projection','no-mode','silent','wrong-generated','draft','identity','inverse-service','lost-detach'].includes(fault))
   assert.equal(r.count('DELETED'),0,fault);
  if(['lost-create','lost-attach','service-verify'].includes(fault))assert.equal(r.policy,false,fault);
 }
 for(const input of ['APPLY\n','APPLY\nATTACH\n']){
  const r=simulate('deploy','ok',input);
  assert.notEqual(r.status,0);
  assert.equal(r.policy,false);
  assert.equal(r.service,false);
 }
 for(const fault of ['stale','identity','inverse-service','projection','no-mode','silent','wrong-generated','draft']){
  const r=simulate('rollback',fault,restore);
  assert.notEqual(r.status,0);
  assert.equal(r.count('DETACHED'),0);
 }
});
