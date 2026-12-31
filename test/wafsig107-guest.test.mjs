// Synthetic shell only. Source the fixed guest tail with mocked TMSH,
// exports, journal verbs, lock and clock. No credential or device access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,readdirSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {wafSignature107 as form} from '../public/ve-scope107.mjs';
const get=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guest=get('../lib/wafsig107-guest.sh').replaceAll('/var/tmp/','./');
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
 if [[ $fault = other ]];then printf other | digest;else printf doc | digest;fi
 if [[ $fault = drift ]];then touch drift;fi
 if [[ $fault = unstable ]];then touch flip;fi
}
interactive_check(){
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
  '-q list asm policy') if [[ -e policy || $fault = exists ]];then echo 'asm policy qa_guard { }';fi ;;
  '-q -c list asm policy /Common/qa_guard') [[ -e policy ]] && echo 'asm policy qa_guard { }' ;;
  '-q list asm policy /Common/qa_guard blocking-mode')
   [[ -e policy ]] || return 1
   if [[ -e flip ]];then echo fail;else printf 'asm policy qa_guard {\n    blocking-mode %s\n}\n' "$mode_now";fi ;;
  '-q load asm policy /Common/qa_guard file '*)
   [[ $(digest <"$7") = "$declaration" && ! -e policy && $action = deploy ]] || return 1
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
mode_now=enabled
if [[ $fault = blocking ]];then mode_now=disabled;fi
required_revision=3
key=$(printf key | digest)
if [[ $action = rollback ]];then identity=$(printf '3 %s %s' "$key" "$(printf doc | digest)" | digest);fi
sig_help(){ [[ $fault != verify ]]; }
sig_inventory(){
 if [[ $1 = before ]];then
  catalog_revision=3
  [[ $fault != revision ]]
 else
  policy_key=$key
  if [[ $fault = altered ]];then policy_key=$boot;fi
  [[ $fault != mismatch ]]
 fi
}
original=$(snapshot)
saved=$(echo saved | digest)
if [[ $action = rollback ]];then touch policy bot;changed=$(snapshot);fi
first=$(snapshot)
`;
function simulate(action,fault,verbs){
 const cwd=mkdtempSync(join(tmpdir(),'wafsig107-'));
 try{
  writeFileSync(join(cwd,'audit'),'');
  const settings=["remove='"+form.undo+"'",
   'declaration='+hash(form.preview),'payload='+Buffer.from(form.preview).toString('base64')].join('\n');
  const result=spawnSync('/bin/bash',['--noprofile','--norc','-c',script+'\n'+settings+'\n'+guest,'fixture',action,fault],
   {cwd,encoding:'utf8',timeout:12000,env:{PATH:'/usr/bin:/bin'},input:verbs});
  assert.ifError(result.error);
  assert.ok(!readdirSync(cwd).some(f=>f.startsWith('studio-guard')));
  const events=readFileSync(join(cwd,'audit'),'utf8').trim().split('\n');
  const count=event=>events.filter(e=>e===event).length;
  assert.ok(count('CREATED')<=1&&count('DELETED')<=1);
  return {...result,events,count,policy:existsSync(join(cwd,'policy')),bot:existsSync(join(cwd,'bot'))};
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
const options={skip:process.platform!=='linux'&&'Requires Linux file ownership checks'};
test('detached review never commits, create validates the retained inverse, explicit reversal confirms both inventories',options,()=>{
 for(const [action,verbs,end,kept] of [['inspect','','CLOSED',false],['review','CLOSE\n','CLOSED',false],
  ['deploy','APPLY\nRETAIN\n','RETAINED',true],['deploy','APPLY\nRESTORE\nCONFIRM\n','RESTORED',false],
  ['rollback','RESTORE\nCONFIRM\n','RESTORED',false]]){
  const r=simulate(action,'ok',verbs);
  assert.equal(r.status,0,action+' '+r.stdout+r.stderr);
  assert.equal(r.stdout.trim().split('\n').at(-1),end);
  assert.equal(r.policy,kept);
  assert.equal(r.bot,kept);
  assert.equal(r.count('CREATED'),Number(action==='deploy'));
  assert.equal(r.count('DELETED'),Number(end==='RESTORED'));
  if(action==='deploy'||action==='rollback')assert.ok(r.count('EXPORT')>=2&&r.count('INVERSE')>=1);
 }
});
test('mismatches, residue and stale post-state never produce a successful receipt',options,()=>{
 for(const fault of ['exists','verify','revision','network','apm','lock','saved','foreign','duplicate','export','unstable','inverse','blocking','drift','residue','lost-create','lost-delete','mismatch']){
  const restore=fault==='residue'||fault==='lost-delete';
  const r=simulate('deploy',fault,restore?'APPLY\nRESTORE\nCONFIRM\n':'APPLY\nRETAIN\n');
  assert.notEqual(r.status,0,fault);
  assert.doesNotMatch(r.stdout,/RETAINED|RESTORED/);
  if(['exists','verify','revision','network','apm','lock'].includes(fault))assert.equal(r.count('CREATED'),0,fault);
  if(['foreign','duplicate','saved','drift','inverse'].includes(fault))assert.equal(r.count('DELETED'),0,fault);
  if(['blocking','export','unstable','lost-create','lost-delete'].includes(fault))assert.ok(!r.policy&&!r.bot,fault);
  if(fault==='residue')assert.ok(!r.policy&&r.bot);
 }
 const disconnected=simulate('deploy','ok','APPLY\n');
 assert.ok(disconnected.status!==0&&!disconnected.policy&&!disconnected.bot);
 assert.equal(disconnected.count('DELETED'),1);
});
test('a different policy identity, changed export or vendor drift cannot authorize a deletion',options,()=>{
 for(const fault of ['altered','other','revision','mismatch','inverse','drift','unstable']){
  const r=simulate('rollback',fault,'RESTORE\nCONFIRM\n');
  assert.notEqual(r.status,0,fault);
  assert.ok(r.policy&&r.bot&&r.count('DELETED')===0);
 }
});
