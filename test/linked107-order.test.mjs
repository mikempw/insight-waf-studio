// No guest connection. Exercise the exact guard and command order using
// a pipe for the supervisor and fixed synthetic application state.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {readFileSync,existsSync} from 'node:fs';
import {accessVectors} from './access107.mjs';
import {detachedLifecycleProgram} from './detached107-lifecycle.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const ref={name:'F5BIGIP1',modules:'apm,asm,ltm',disposableCopy:true,
 ...Object.fromEntries(['target','config','point','boot','running','saved'].map((k,i)=>[k,String(i).repeat(64)]))};
const [,forward,inverse]=accessVectors().find(([id])=>id==='access-pair');

test('the linked grant binds the wizard pair in dependency order and only the reverse removal order',()=>{
 const s=detachedLifecycleProgram(ref,'linked');
 assert.ok(s.includes("create='"+forward[0]+"'\nremove='"+inverse[0]+"'"));
 assert.ok(s.includes("next_create='"+forward[1]+"'\nnext_remove='"+inverse[1]+"'"));
 assert.ok(s.includes('commit_detached() (\n  (( $# == 2 ))'));
 assert.equal(s.split("send_line 'submit cli transaction'").length,2);
 assert.ok(s.includes("combined='REJECTED 01070295:3'"));
 assert.throws(()=>detachedLifecycleProgram({...ref,disposableCopy:false},'linked'));
 assert.throws(()=>detachedLifecycleProgram({...ref,modules:'apm,ltm'},'linked'));
});

test('linked rollback rejects permutations, extra commands, drift and missing authorization',{skip:!existsSync(bash)},()=>{
 const src=readFileSync(new URL('./detached107-lifecycle.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const guard=src.slice(src.indexOf('preimage(){'),src.indexOf('discard(){'));
 assert.match(guard,/guard_submission/);
 const script=[
  'set -e','baseline(){ [[ $state == empty ]]; }','retained(){ [[ $state == held ]]; }',guard,
  'create=$1;next_create=$2;remove=$3;next_remove=$4;state=empty;phase=CREATE',
  'exec 4>&1 3< <(printf "SUBMIT CREATE\\nSUBMIT DELETE\\n")',
  'if guard_submission "$1" || guard_submission "$2" "$1" || guard_submission "$1" "$2" "$3";then exit 20;fi',
  'guard_submission "$1" "$2"',
  'phase=DELETE',
  'if guard_submission "$3" "$4";then exit 21;fi',
  'state=held',
  'if guard_submission "$4" "$3" || guard_submission "$3";then exit 22;fi',
  'guard_submission "$3" "$4"',
  'exec 3</dev/null',
  'if guard_submission "$3" "$4";then exit 23;fi'
 ].join('\n');
 const run=spawnSync(bash,['--noprofile','--norc','-c',script,'synthetic',...forward,...inverse],
  {encoding:'utf8',timeout:10000,windowsHide:true});
 assert.ifError(run.error);
 assert.equal(run.status,0,run.stderr);
 assert.equal(run.stdout,'READY CREATE\nREADY DELETE\nREADY DELETE\n');
});
