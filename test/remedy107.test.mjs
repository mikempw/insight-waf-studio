import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {remedyCases,remedyScope,remedyProgram,parseRemedy} from './remedy107.mjs';

const ref={modules:'asm,ltm',boot:'a'.repeat(64),saved:'b'.repeat(64),running:'c'.repeat(64)};
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const {commands,declarations}=remedyCases();

test('the survey is bound to the fixed 1.07 cases and both original profiles',()=>{
 assert.equal(remedyScope(),'4046b59731ef23901d3bb00608c7b78bd3b183e846027ef34ab9fc7f41b1197d');
 assert.equal(commands.length,22);
 assert.equal(declarations.length,12);
 for(const patch of [{disposableCopy:true},{modules:'ltm'},{boot:'x'}])assert.throws(()=>remedyProgram({...ref,...patch}));
 assert.throws(()=>remedyProgram(ref,commands));
 for(const modules of ['asm,ltm','apm,ltm']){
  const s=remedyProgram({...ref,modules});
  assert.doesNotMatch(s,/submit cli transaction(?! validate-only)|commit_priority|save sys config|load sys config(?! verify merge file)/);
  assert.equal(s.match(/^probe_pair /gm).length,22);
  assert.equal(s.match(/^merge_probe /gm).length,12);
  assert.match(s,/guard_submission && .*bigip_base.conf/);
  assert.match(s,/result=\$\(verify_file .+\) && unchanged/);
  assert.match(s,/result=\$\(interactive_check "\$@"\) \|\| exit 81/);
  assert.match(s,/trap 'rm -f -- "\$f"' EXIT/);
  if(existsSync(bash)){
   const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:s,encoding:'utf8',windowsHide:true});
   assert.equal(result.status,0,result.stderr);
  }
 }
});

test('strict stage and merge categories cannot be interchanged or upgraded',()=>{
 for(const [i,[id]] of commands.entries()){
  for(const [f,u] of [['CLEAN','CLEAN'],['CLEAN','REJECTED 01020036:3'],['STAGE_SYNTAX','SKIPPED'],['SUBMIT_FAILURE','SKIPPED']])
   assert.deepEqual(parseRemedy(i,[id,f,u].join('|')),{id,forward:f,combined:u});
  for(const invalid of ['ACCEPTED|MERGE_ONLY','CLEAN|SKIPPED','STAGE_READ|SKIPPED','SUBMIT_FAILURE|CLEAN','CLEAN|CLEAN|extra'])
   assert.throws(()=>parseRemedy(i,id+'|'+invalid));
 }
 for(const [i,[id]] of declarations.entries()){
  const index=i+commands.length;
  for(const merge of ['ACCEPTED','REJECTED 01020036:3','INCONCLUSIVE'])
   assert.deepEqual(parseRemedy(index,id+'|'+merge+'|MERGE_ONLY'),{id,merge});
  for(const invalid of ['ACCEPTED|CLEAN','CLEAN|MERGE_ONLY','REJECTED 01020036:5|MERGE_ONLY','ACCEPTED|MERGE_ONLY|more'])
   assert.throws(()=>parseRemedy(index,id+'|'+invalid));
 }
 assert.throws(()=>parseRemedy(0,'other|CLEAN|CLEAN'));
 assert.throws(()=>parseRemedy(34,'other|ACCEPTED|MERGE_ONLY'));
});
