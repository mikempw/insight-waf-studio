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
  if(fault.startsWith('python-')){
   writeFileSync(join(cwd,'python3'),'#!/bin/bash\nexit '+(fault==='python-timeout'?124:0)+'\n',{mode:0o700});
  }
  writeFileSync(join(cwd,'tmsh'),`#!/bin/bash
set -eu
[[ $# = 8 && "$8" = overwrite && "$1 $2 $3 $4 $5 $6" = '-q save asm policy /Common/qa_guard json-file' ]]
file=$7
dir=$(dirname "$file")
[[ "$dir" = "$PWD" && "$file" = "$dir"/studio-guard-????????????.json ]]
[[ "$(stat -c %a "$dir")" = 700 && -f "$file" && ! -L "$file" ]]
[[ "$(stat -c %a:%h:%s "$file")" = 600:1:0 ]]
rm -- "$file"
echo export >>called
echo 'private appliance message'
echo 'private appliance error' >&2
case "$fault" in
 missing) exit 0;;
 timeout) exit 124;;
 failed) cat fixture >"$file";exit 1;;
 link) ln -s "$PWD/fixture" "$file";;
 hardlink) ln fixture "$file";;
 public) cat fixture >"$file";chmod 666 "$file";;
 delegated) cat fixture >"$file";chmod 644 "$file";;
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
  const expected=['fixture','tmsh'];
  if(status!==40)expected.push('called');
  if(fault.startsWith('python-'))expected.push('python3');
  assert.deepEqual(readdirSync(cwd).sort(),expected.sort());
  if(status!==40)assert.equal(readFileSync(join(cwd,'called'),'utf8'),'export\n');
  assert.deepEqual(readFileSync(join(cwd,'fixture')),Buffer.from(payload));
 }finally{rmSync(cwd,{recursive:true,force:true})}
}

test('the isolated guest helper checks only the fixed name and both modes without leaking policy contents',shell,()=>{
 run();
 run({payload:transparent,args:['disabled'],fault:'readonly'});
 run({fault:'delegated'});
 run({args:['disabled'],status:44});
 run({payload:transparent,status:45});
});
test('invalid selectors never create an export or dispatch a command',shell,()=>{
 for(const args of [[],['enabled','extra'],['blocking'],['disabled\n'],['enabled; echo payload']])run({args,status:40});
});
test('failed exports, unsafe files and missing content cannot pass and leave no guest copy',shell,()=>{
 for(const [fault,status] of Object.entries({
  missing:49,failed:42,timeout:48,link:50,hardlink:50,fifo:50,public:52,size:42,'delegated-size':53
 }))run({fault,status});
 run({payload:'',status:53});
});
test('a parser timeout or silent interpreter cannot confirm the policy mode',shell,()=>{
 run({fault:'python-timeout',status:61});
 run({fault:'python-silent',status:43});
});
test('exact fixture identity, structure and enforcement mode are required',shell,()=>{
 for(const [payload,status] of [
  [blocking.replace('qa_guard','other'),57],
  [blocking.replace('"/Common/qa_guard"','"/Other/qa_guard"'),62],
  [blocking.replace('"Common"','"Other"'),62],
  [blocking.replace('"blocking"','true'),59],
  [blocking.replace('"blocking"','"enabled"'),59],
  [blocking.replace('"enforcementMode"','"mode"'),58],
  [blocking.replace('"policy"','"wrapper"'),56],
  [blocking.replace('{"policy"','{"extra":42,"policy"'),56],
  ['null',56],['{"policy":[]}',56],[blocking+'[]',55]
 ])run({payload,status});
});
test('duplicate keys, malformed encoding and invalid JSON numbers fail even outside the selected fields',shell,()=>{
 for(const payload of [
  blocking.replace('{"policy"','{"policy":null,"policy"'),
  blocking.replace('"name"','"\\u006eame":"other","name"'),
  blocking.replace('"enforcementMode"','"enforcementMode":"transparent","enforcementMode"'),
  blocking.replace('"private content"','{"a":1,"a":1}')
 ])run({payload,status:60});
 for(const payload of [
  ...['NaN','-Infinity','1e800','"\\ud800"'].map(value=>blocking.replace('"private content"',value)),
  Buffer.from(blocking.replace('private content','\xff'),'latin1')
 ])run({payload,status:55});
});
