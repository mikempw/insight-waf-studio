import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {singletons} from './rc46-platform.mjs';
import {singletonScript,singletonResult,singletonTransport,singletonReference} from './rc88-singletons.mjs';

const stamp='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(c=>c.repeat(64)).join(' ');
const binding={host:'192.0.2.7',modules:'asm,ltm',snapshot:stamp};
const transport=['-S','/tmp/fake.sock','-oBatchMode=yes','-oProxyCommand=false','-T','-F','/dev/null',
 '-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',
 '-oUserKnownHostsFile=/tmp/fake.keys','-oNumberOfPasswordPrompts=1',
 '-oPreferredAuthentications=keyboard-interactive','--','root@'+binding.host];
const rows=[...singletons.values()];
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";

test('only the attended host, exact PTY probe, fixed commands and ASM + LTM snapshot are eligible',()=>{
 assert.deepEqual(singletonTransport(transport,binding),transport);
 for(const patch of [{host:'192.0.2.8'},{modules:'apm,ltm'},{snapshot:stamp+' extra'},
  {snapshot:stamp.replace('17.5','21.1')},{snapshot:stamp.replace('Standalone','Unknown')}]){
  assert.throws(()=>singletonTransport(transport,{...binding,...patch}));
 }
 for(const change of [a=>a.push('-v'),a=>a[1]='none',a=>a[3]='-oProxyCommand=changed',
  a=>a[8]='-oStrictHostKeyChecking=no',a=>a[10]='-oUserKnownHostsFile=relative',a=>a.pop()]){
  const args=[...transport];
  change(args);
  assert.throws(()=>singletonTransport(args,binding));
 }
 const script=singletonScript();
 assert.ok(script.includes('submit cli transaction validate-only'));
 assert.doesNotMatch(script,/load sys config|save sys config/);
 assert.deepEqual(script.split('\n').filter(line=>line.includes('modify ')),
  rows.flatMap(([,,change,undo])=>[[change],[change,undo]].map(commands=>
   'interactive_check '+commands.map(quote).join(' ')+' || exit 76')));
 const value=rows[0][2];
 try{
  rows[0][2]+=' changed';
  assert.throws(()=>singletonScript());
  assert.throws(()=>singletonReference());
 }finally{rows[0][2]=value}
});

const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
 readFileSync(new URL('../offline/src/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
// Substitute all appliance primitives locally. No real SSH or tmsh.
const stub=String.raw`
set -o pipefail
mode=PTY
first="$stamp"
count=0
echo "PTY $first"
snapshot(){
 if [[ $fault = drift && $count -gt 0 ]]; then echo changed; else echo "$first"; fi
}
tmsh(){
 if [[ "$*" = '-q list sys provision level' ]]; then
  printf 'sys provision asm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n'
  if [[ $fault = modules ]]; then printf 'sys provision sslo {\n level nominal\n}\n'; fi
  return 0
 fi
 case "$*" in
  '-q -c list sys ntp servers') idx=0; value='servers none';;
  '-q -c list analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port')
    idx=1; value=$'offbox-protocol none\n    offbox-tcp-addresses none\n    offbox-tcp-port 0';;
  '-q -c list sys url-db download-schedule urldb status') idx=2; value='status true';;
  '-q -c list sys provision sslo level') idx=3; value='level none';;
  *) echo UNEXPECTED >&2; return 1;;
 esac
 if [[ $fault = missing ]]; then return 1; fi
 if [[ $fault = "$idx" || ($fault = after && $count -gt 0) ]]; then value='unknown private value'; fi
 printf 'fixture {\n    %s\n}\n' "$value"
}
interactive_check(){
 count=$((count+1))
 printf '%s\n' "$*" >&2
 if [[ $fault = reject ]]; then return 1; fi
 echo CLEAN
}
`;
function simulate(fault,expected=stamp){
 const script=singletonScript();
 assert.ok(script.includes(probe));
 const local=script.replace(probe,()=>stub);
 const env={PATH:'/usr/bin:/bin',fault,stamp};
 const run=spawnSync('/bin/bash',['--noprofile','--norc','-c',local],
  {encoding:'utf8',input:expected+'\n',timeout:10000,env});
 assert.ifError(run.error);
 return run;
}
const linux={skip:process.platform!=='linux'};
test('exact prior settings permit eight fixed validate-only transactions with complete discard output',linux,()=>{
 const run=simulate('none');
 assert.equal(run.status,0);
 assert.deepEqual(run.stderr.trim().split('\n'),rows.flatMap(([,,change,undo])=>[change,change+' '+undo]));
 const output=singletonResult(run,stamp);
 assert.deepEqual(output,singletonReference());
 assert.equal(output.accepted.length,8);
 assert.equal(output.outcome,'VALIDATED_ONLY');
 assert.equal(output.deploymentEnabled,false);
 assert.equal(output.rollbackVerified,false);
 assert.ok(!JSON.stringify(output).includes(stamp));
 for(const patch of [{status:1},{signal:'SIGTERM'},{error:new Error('private')},
  {stdout:run.stdout.replace('CLEAN\n','')},{stdout:run.stdout.replace('DISCARDED 2','DISCARDED 1')},
  {stdout:run.stdout.replace(stamp,'other')},{stdout:run.stdout+'extra\n'}]){
  assert.throws(()=>singletonResult({...run,...patch},stamp),/unconfirmed/);
 }
});
test('all prior settings and identity checks complete before staging, every failed check stops immediately',linux,()=>{
 for(const [fault,status,staged] of [['0',81,0],['1',82,0],['2',83,0],['3',84,0],
   ['missing',81,0],['modules',75,0],['wrong',75,0],['drift',75,1],['after',81,1],['reject',76,1]]){
  const run=simulate(fault,fault==='wrong'?stamp.replace('aaaa','bbbb'):stamp);
  assert.equal(run.status,status,fault);
  assert.equal(run.stderr,staged?rows[0][2]+'\n':'',fault);
  assert.throws(()=>singletonResult(run,stamp),err=>
   !err.message.includes('private')&&!err.message.includes(stamp)&&err.message.includes('Preserve both holds.'));
 }
});
