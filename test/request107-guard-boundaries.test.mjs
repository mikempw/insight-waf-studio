// Focused guard-boundary tests. Extract only the local preimage functions,
// never the PTY, tmsh, lock, file I/O, transport or submission code.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {detachedLifecycleProgram} from './detached107-lifecycle.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git','bin','bash.exe'):'/bin/bash';
const ref={name:'F5BIGIP2',modules:'apm,ltm',disposableCopy:true,
 ...Object.fromEntries(['boot','target','running','saved','point','config'].map(k=>[k,hash(k)]))};
const program=detachedLifecycleProgram(ref,'request');
function part(start,end){
 const s=program.indexOf(start),e=program.indexOf(end,s+start.length);
 assert.ok(s>=0&&e>s);
 return program.slice(s,e);
}
const funcs=[
 part('request_initial=','\nunset LC_ALL\nsame(){'),
 part('baseline(){','\ndiscard(){')
].join('\n');
assert.doesNotMatch(funcs,/\btmsh\b|commit_detached|interactive_check|submit cli/);

function run(fault){
 const testShell=[
 'set -uo pipefail',
 ...['remove','next_remove','third_remove','last_remove'].map(k=>program.split('\n').find(s=>s.startsWith(k+'='))),
 'fault='+fault,
 funcs,
 `exec 3< <(printf 'SUBMIT DELETE\\n') 4>&1
running=${hash('baseline')}
post=${hash('post')}
bad=${hash('bad')}
first="17.5.1.6 0.0.25 nominal Standalone $running ${hash('ltm')} ${hash('net')}"
expected=$first
phase=CREATE
next_create=
environment(){ return 0; }
guard_snapshot(){ return 0; }
checks=0
request_projection(){
 local prior=$running mine=$running full=$running
 if [[ $2 = retained ]];then
  mine=$post
  full=$post
  if [[ $checks = 2 ]];then
   case $fault:$1 in
    prior:namespace)prior=$bad;;
    root:root)full=$bad;;
    mine:local)mine=$bad;;
    group:root)mine=$bad;;
   esac
  fi
 fi
 if [[ $2 = empty && $phase = DELETE && $fault:$1 = leftover:root ]];then full=$bad;fi
 echo "$prior $mine $full"
}
baseline || exit 1
expected="17.5.1.6 0.0.25 nominal Standalone $post ${hash('ltm')} ${hash('net')}"
if [[ $fault = network ]];then expected="${'$'}{expected% *} $bad";fi
retained || exit 2
retained || exit 3
phase=DELETE
environment(){ ((checks+=1));return 0; }
args=("$remove" "$next_remove" "$third_remove" "$last_remove")
if [[ $fault = order ]];then args[1]=$third_remove;args[2]=$next_remove;fi
if [[ $fault = partial ]];then unset 'args[3]';fi
(guard_submission "${'$'}{args[@]}") || exit 4
echo GUARDED
expected=$first
baseline || exit 5
echo EMPTY`].join('\n');
 const r=spawnSync(bash,['--noprofile','--norc'],{encoding:'utf8',windowsHide:true,timeout:5000,input:testShell});
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 return [r.status,r.stdout.trim()];
}
test('only exact retained inverse passes every guard',()=>{
 assert.deepEqual(run('none'),[0,'READY DELETE\nGUARDED\nEMPTY']);
 for(const fault of ['order','partial'])assert.deepEqual(run(fault),[4,'']);
 assert.deepEqual(run('network'),[2,'']);
});
test('a successful permit never skips fresh root and namespace checks',()=>{
 for(const fault of ['prior','root','mine','group'])assert.deepEqual(run(fault),[4,'READY DELETE']);
 assert.deepEqual(run('leftover'),[5,'READY DELETE\nGUARDED']);
});
