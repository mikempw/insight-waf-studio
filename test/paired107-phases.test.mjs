// Exercise the real guest protocol locally. The synthetic raw snapshot
// changes only on commit, independently of scoped drift or read failures.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const guest=readFileSync(new URL('../lib/plan-guest.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const fixture=`
set -o pipefail
mode=PTY
format=2
boot=fixture
untouched=peers
original='17.5.1.6 0.0.25 nominal Standalone base'
changed='17.5.1.6 0.0.25 nominal Standalone post'
forward=(apply)
reverse=(undo)
snapshot(){
 if [[ -e raw_changed ]];then echo drift;return;fi
 if [[ ! -e reversed && ( $action = rollback || -e applied ) ]];then echo "$changed";else echo "$original";fi
}
first=$(snapshot)
guard_submission(){ same "$expected"; }
read(){
 builtin read "$@" || return 1
 if [[ "$fault" = "$verb" ]];then touch drift;fi
 return 0
}
scoped(){
 if same "$original";then [[ $1 = original ]] || return 1
 else [[ $1 = changed ]] || return 1;fi
 if [[ -e reversed && $fault = READ_FAILED ]];then return 1;fi
 if [[ $verb = RETAIN && $fault = RAW_DRIFT ]];then touch raw_changed;fi
 if [[ -e drift || ( -e reversed && $fault = PEER_CHANGED ) ]];then echo altered;else echo peers;fi
}
paired_other(){ [[ $paired_kind = linked ]] && scoped "$1"; }
protection_other(){ [[ -z $paired_kind ]] && scoped "$1"; }
paired_preflight(){ return 0; }
scoped_defaults(){ echo fixture; }
tmsh(){ [[ "$*" = '-q -c cd /; list net vlan recursive' ]]; }
wait_monitors(){ return 0; }
interactive_check(){
 if [[ $fault = REHEARSAL && $verb = RESTORE && $1 = undo ]];then touch drift;fi
 echo CLEAN
}
commit_plan(){
 echo "$1" >>events
 case "$1" in
  apply) same "$original" && touch applied || return 1;;
  undo) same "$changed" && touch reversed || return 1;;
  *) return 1;;
 esac
 echo CLEAN
}
`;

for(const [extension_kind,paired_kind] of [
 ['apm url-filter',''],['security bot-defense profile',''],['apm policy access-policy','linked']
]){
 function run(action,input,fault,code,commands,ack){
  const cwd=mkdtempSync(join(tmpdir(),'studio-guest-phases-'));
  try{
   writeFileSync(join(cwd,'guest.sh'),fixture+guest);
   const r=spawnSync(bash,['--noprofile','--norc','guest.sh'],{
    env:{...process.env,extension_kind,paired_kind,action,fault},input,cwd,encoding:'utf8',windowsHide:true,timeout:15000
   });
   assert.ifError(r.error);
   assert.equal(r.status,code,fault+' '+r.stderr+r.stdout);
   assert.equal(r.stderr,'');
   assert.match(r.stdout,/\nREADY\n/);
   const events=join(cwd,'events');
   assert.equal(existsSync(events)?readFileSync(events,'utf8'):'',commands);
   assert.deepEqual(r.stdout.split('\n').filter(line=>['RESTORED','RETAINED'].includes(line)),ack?[ack]:[]);
  }finally{rmSync(cwd,{recursive:true,force:true})}
 }
 test(extension_kind+' retains and rolls back only with stable scoped peers',{skip},()=>{
  run('deploy','APPLY\nRETAIN\n','',0,'apply\n','RETAINED');
  run('rollback','RESTORE\n','',0,'undo\n','RESTORED');
  run('deploy','APPLY\n','',93,'apply\nundo\n');
 });
 test(extension_kind+' detects scoped drift during controller waits or inverse rehearsal',{skip},()=>{
  run('deploy','APPLY\n','APPLY',87,'');
  run('deploy','APPLY\nRETAIN\n','RETAIN',97,'apply\n');
  run('deploy','APPLY\nRETAIN\n','RAW_DRIFT',97,'apply\n');
  run('rollback','RESTORE\n','RESTORE',94,'');
  run('deploy','APPLY\nRESTORE\n','REHEARSAL',94,'apply\n');
 });
 test(extension_kind+' refuses to confirm restoration on peer drift or failed scoped listing',{skip},()=>{
  run('rollback','RESTORE\n','PEER_CHANGED',94,'undo\n');
  run('deploy','APPLY\nRESTORE\n','READ_FAILED',94,'apply\nundo\n');
 });
}
