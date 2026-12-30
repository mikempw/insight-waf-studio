// Run only the generated Bash checkpoint in a private fixture directory.
// All TMSH responses, boot IDs, writer locks and file reads are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmdirSync,unlinkSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {saveProgram} from './carrier107-save.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const hash=text=>createHash('sha256').update(text).digest('hex');
const running='sys global-settings {\n    hostname fixture.invalid\n}\n';
const boot=hash('fixture boot'),prior=hash('original'),next=hash('checkpoint'),base=hash('base');
const saved=hash(prior+'  fixture.conf\n'+base+'  fixture_base.conf\n');

// A matching prefix followed by failure is different from clean EOF.
// Counters survive the subshells used by command substitution and pipes.
const mocks=String.raw`
flock(){
 [[ "$*" = "-n 8" && ./lock -ef /proc/$$/fd/8 && "$fault" != contention ]]
}
phase(){
 if [[ -f first_read ]];then echo late
 elif [[ -f submitted ]];then echo after
 else echo before;fi
}
sha256sum(){
 if [[ $# == 0 ]];then command sha256sum;return;fi
 local stage value
 stage=$(phase)
 case "$*" in
  fixture_boot)
   value="$boot"
   if [[ "$fault" = "$stage-boot-drift" ]];then value="$base";fi
   printf '%s  fixture_boot\n' "$value"
   [[ "$fault" != "$stage-boot-error" ]] ;;
  'fixture.conf fixture_base.conf')
   value="$prior"
   if [[ "$stage" != before && "$fault" != unchanged ]];then value="$next";fi
   if [[ "$stage" = after ]];then echo read >first_read;fi
   if [[ "$stage" = late ]];then echo read >second_read;fi
   if [[ "$fault" = "$stage-files-drift" ]];then value="$base";fi
   printf '%s  fixture.conf\n' "$value"
   if [[ "$fault" = "$stage-files-partial" ]];then return 1;fi
   printf '%s  fixture_base.conf\n' "$base"
   [[ "$fault" != "$stage-files-error" ]] ;;
  *) return 97 ;;
 esac
}
tmsh(){
 local stage module
 stage=$(phase)
 case "$*" in
  '-q show cm sync-status')
   echo 'Status Standalone'
   [[ "$fault" != "$stage-sync-error" ]] ;;
  '-q show sys failover')
   if [[ "$fault" = "$stage-standby" ]];then echo 'Failover standby';else echo 'Failover active';fi ;;
  '-q show sys mcp-state')
   echo full-config-load-succeed
   [[ "$fault" != "$stage-mcp-error" ]] ;;
  '-q show sys ready')
   printf 'config yes\nlicense yes\n'
   if [[ "$fault" != "$stage-ready-partial" ]];then echo 'provision yes';fi ;;
  '-q list sys provision level')
   for module in $active_fixture;do
    printf 'sys provision %s {\n    level nominal\n}\n' "$module"
   done
   if [[ "$fault" = "$stage-profile-drift" ]];then
    printf 'sys provision pem {\n    level nominal\n}\n'
   fi
   [[ "$fault" != "$stage-profile-error" ]] ;;
  '-q -c cd /; list recursive')
   printf '%s' "$inventory"
   if [[ "$fault" = "$stage-running-drift" ]];then echo 'sys db unexpected { }';fi
   [[ "$fault" != "$stage-running-error" ]] ;;
  '-q save sys config')
   [[ "$stage" = before && -d ./lock ]] || exit 98
   printf 'save\n' >>submitted
   [[ "$fault" != save-error ]] ;;
  *) exit 99 ;;
 esac
}
`;

function run(fault,modules='cgnat,ltm'){
 const guest=saveProgram({boot,running:hash(running),saved,modules,disposableCopy:true})
  .replaceAll('/var/run/insight-studio-priority94','./lock')
  .replaceAll('/proc/sys/kernel/random/boot_id','fixture_boot')
  .replaceAll('/config/bigip.conf','fixture.conf')
  .replaceAll('/config/bigip_base.conf','fixture_base.conf');
 assert.doesNotMatch(guest,/\/config\/|\/var\/run\/|\/proc\/sys\/|\b(?:ssh|scp|reboot)\b/);
 const dir=mkdtempSync(join(tmpdir(),'studio-save107-'));
 const path=name=>join(dir,name);
 try{
  writeFileSync(path('fixture.sh'),mocks+guest+'\n');
  const run=spawnSync(bash,['--noprofile','--norc','fixture.sh'],{
   cwd:dir,encoding:'utf8',timeout:15000,windowsHide:true,
   env:{...process.env,boot,prior,next,base,inventory:running,active_fixture:modules.replaceAll(',',' '),fault}
  });
  assert.ifError(run.error);
  assert.equal(run.stderr,'',fault);
  const success=fault==='stable',dispatched=success||fault==='save-error'||fault==='unchanged'||/^(after|late)-/.test(fault);
  assert.equal(run.status===0,success,fault);
  assert.equal(run.stdout,success?'SAVED\n':'',fault);
  assert.equal(existsSync(path('submitted')),dispatched,fault);
  if(dispatched)assert.equal(readFileSync(path('submitted'),'utf8'),'save\n',fault);
  assert.equal(existsSync(path('lock')),false,fault);
  if(success||fault.startsWith('late-'))assert.ok(existsSync(path('first_read')),fault);
  if(success)assert.ok(existsSync(path('second_read')),fault);
 }finally{
  for(const name of readdirSync(dir)){
   if(name==='lock')rmdirSync(path(name));
   else unlinkSync(path(name));
  }
  rmdirSync(dir);
 }
}

test('a single save requires stable running state and two matching changed file digests',{skip},()=>{
 for(const modules of ['cgnat,ltm','asm,ltm','apm,ltm'])run('stable',modules);
});
test('failed reads and incomplete prerequisites stop before any save',{skip},()=>{
 for(const fault of ['contention','before-boot-error','before-sync-error','before-mcp-error','before-ready-partial',
  'before-profile-error','before-running-error','before-files-error','before-files-partial','before-files-drift'])run(fault);
});
test('a dispatch with an error, unchanged files or a failed or partial read cannot confirm persistence',{skip},()=>{
 for(const fault of ['save-error','unchanged','after-files-error','after-files-partial','after-running-error',
  'late-files-error','late-files-partial'])run(fault);
});
test('late changes in either state, module allocation, boot or role invalidate the checkpoint',{skip},()=>{
 for(const fault of ['late-files-drift','late-running-drift','late-profile-drift','late-boot-drift','late-standby'])run(fault);
});
