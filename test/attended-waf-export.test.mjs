// Synthetic guest protocol only. A private PATH supplies the sole TMSH stub.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,readdirSync,writeFileSync,truncateSync,rmSync} from 'node:fs';
import {join} from 'node:path';

const shell={skip:process.platform!=='linux'};
const guest=readFileSync(new URL('attended-waf-export.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const blocking='{"policy":{"name":"qa_guard","partition":"Common","fullPath":"/Common/qa_guard","enforcementMode":"blocking","description":"private content"}}';
const transparent='{"policy":{"name":"qa_guard","enforcementMode":"transparent"}}';

function run({args=['enabled'],payload=blocking,fault='',status=0}={}){
 const cwd=mkdtempSync('/tmp/guard-export-');
 try{
  writeFileSync(join(cwd,'fixture'),payload,{mode:0o600});
  if(fault==='delegated-size'){
   writeFileSync(join(cwd,'delegated'),'',{mode:0o600});
   truncateSync(join(cwd,'delegated'),16777217);
  }
  writeFileSync(join(cwd,'tmsh'),`#!/bin/bash
set -eu
[[ $# = 7 && "$1 $2 $3 $4 $5 $6" = '-q save asm policy /Common/qa_guard json-file' ]]
file=$7
dir=$(dirname "$file")
[[ "$dir" = "$PWD"/studio-guard-export.???????? && "$file" = "$dir/qa_guard.json" ]]
[[ "$(stat -c %a "$dir")" = 700 && ! -e "$file" && ! -L "$file" ]]
echo export >>called
echo 'private appliance message'
echo 'private appliance error' >&2
case "$fault" in
 missing) exit 0;;
 failed) cat fixture >"$file";exit 1;;
 link) ln -s "$PWD/fixture" "$file";;
 hardlink) ln fixture "$file";;
 public) cat fixture >"$file";chmod 644 "$file";;
 fifo) mkfifo "$file";;
 readonly) cat fixture >"$file";chmod 400 "$file";;
 delegated-size) mv delegated "$file";;
 size) truncate -s 16777217 "$file";;
 *) cat fixture >"$file";;
esac
`,{mode:0o700});
  const source=guest.replaceAll('/var/tmp',cwd);
  const r=spawnSync('/bin/bash',['--noprofile','--norc','-c',source+'\ncheck_export "$@"','test',...args],{
   cwd,env:{PATH:cwd+':/usr/bin:/bin',fault},encoding:'utf8',timeout:5000,maxBuffer:1024});
  assert.ifError(r.error);
  assert.equal(r.status,status,fault);
  assert.equal(r.stdout,'');
  assert.equal(r.stderr,'');
  assert.deepEqual(readdirSync(cwd).sort(),status===40?['fixture','tmsh']:['called','fixture','tmsh']);
  if(status!==40)assert.equal(readFileSync(join(cwd,'called'),'utf8'),'export\n');
  assert.deepEqual(readFileSync(join(cwd,'fixture')),Buffer.from(payload));
 }finally{rmSync(cwd,{recursive:true,force:true})}
}

test('the isolated guest helper checks only the fixed name and both modes without leaking policy contents',shell,()=>{
 run();
 run({payload:transparent,args:['disabled'],fault:'readonly'});
 run({args:['disabled'],status:44});
 run({payload:transparent,status:45});
});
test('invalid selectors never create an export or dispatch a command',shell,()=>{
 for(const args of [[],['enabled','extra'],['blocking'],['disabled\n'],['enabled; echo payload']])run({args,status:40});
});
test('failed exports, unsafe files and missing content cannot pass and leave no guest copy',shell,()=>{
 for(const fault of ['missing','failed','link','hardlink','fifo','public','size','delegated-size'])
  run({fault,status:['size','failed'].includes(fault)?42:43});
 run({payload:'',status:43});
});
test('exact fixture identity, structure and enforcement mode are required',shell,()=>{
 for(const payload of [
  blocking.replace('qa_guard','other'),
  blocking.replace('"/Common/qa_guard"','"/Other/qa_guard"'),
  blocking.replace('"Common"','"Other"'),
  blocking.replace('"blocking"','true'),
  blocking.replace('"blocking"','"enabled"'),
  blocking.replace('"enforcementMode"','"mode"'),
  blocking.replace('"policy"','"wrapper"'),
  blocking.replace('{"policy"','{"extra":42,"policy"'),
  'null','{"policy":[]}',blocking+'[]'
 ])run({payload,status:43});
});
test('duplicate keys, malformed encoding and invalid JSON numbers fail even outside the selected fields',shell,()=>{
 for(const payload of [
  blocking.replace('{"policy"','{"policy":null,"policy"'),
  blocking.replace('"name"','"\\u006eame":"other","name"'),
  blocking.replace('"enforcementMode"','"enforcementMode":"transparent","enforcementMode"'),
  ...['{"a":1,"a":1}','NaN','-Infinity','1e800','"\\ud800"'].map(value=>blocking.replace('"private content"',value)),
  Buffer.from(blocking.replace('private content','\xff'),'latin1')
 ])run({payload,status:43});
});
