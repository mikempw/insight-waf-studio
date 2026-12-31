// Synthetic inputs only. No network access, command submission or evidence.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {telemetryRepeat107,telemetryRepeatInventory107} from './telemetry107-repeat.mjs';

const guest=telemetryRepeatInventory107();
const python=process.platform==='win32'?'python':'python3';
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const hash=s=>createHash('sha256').update(s).digest('hex');
const prefix='ltm rule Common/sibling {\nwhen HTTP_REQUEST {\n    return\n}\n}\n';
const tail='sys global-settings {\n    hostname lab.invalid\n}\n';
const empty='analytics global-settings { }\n';
const explicit='analytics global-settings {\n    offbox-protocol none\n    offbox-tcp-addresses none\n    offbox-tcp-port 0\n}\n';
const active='analytics global-settings {\n    offbox-protocol tcp\n    offbox-tcp-addresses {\n        192.0.2.18\n    }\n    offbox-tcp-port 514\n}\n';
const compact=active.replace('{\n        192.0.2.18\n    }','{ 192.0.2.18 }');
const initial=prefix+empty+tail, retained=prefix+active+tail;
const absent=prefix+tail;
const projection=guest.split("-E -S -B -c '")[1].split("' ")[0];
function read(input,view,phase,prior,now){
 const p=spawnSync(python,['-E','-S','-B','-c',projection,view,phase,hash(prior),hash(now)],{input,encoding:'utf8',timeout:10000});
 assert.ifError(p.error);
 assert.equal(p.stderr,'');
 assert.equal(p.stdout,'');
 assert.ok([0,1].includes(p.status));
 return p.status===0;
}
test('repeat readback matches an existing empty singleton exactly, including its position',()=>{
 assert.ok(read(initial,'root','empty',initial,initial));
 assert.ok(read(explicit,'effective','empty',initial,initial));
 for(const fields of [active,compact]){
  const post=prefix+fields+tail;
  assert.ok(read(post,'root','owned',initial,post));
  assert.ok(read(fields,'effective','owned',initial,post));
 }
 assert.ok(read(initial,'root','empty',initial,initial));
});
test('an originally absent entry cannot be certified by deleting the residual empty stanza in the comparison',()=>{
 assert.equal(read(absent,'root','empty',absent,absent),false);
 assert.equal(read(retained,'root','owned',absent,retained),false);
 assert.equal(read(initial,'root','empty',absent,initial),false);
 for(const raw of [prefix+explicit+tail,initial+empty,empty,initial.replace(' { }',' {  }'),initial.replace(' { }',' {\n}')])
  assert.equal(read(raw,'root','empty',raw,raw),false);
});
test('no sibling drift, duplicate fields, shifted stanza, changed port or additional receiver',()=>{
 for(const post of [active+prefix+tail,retained+empty,retained+active,
  retained.replace('lab.invalid','changed.invalid'),retained.replace('return','return '),
  retained.replace('514','515'),retained.replace('tcp\n','tcp\n    offbox-protocol tcp\n'),
  retained.replace('192.0.2.18','192.0.2.18 192.0.2.19'),retained.replace('514','514\n    extra 1'),
  retained.replace('192.0.2.18','192.0.2.18:514'),retained.slice(0,-1),retained+'\x00\n',retained+'\n'])
  assert.equal(read(post,'root','owned',initial,post),false);
 assert.equal(read(retained,'root','owned',initial,initial),false);
 assert.equal(read(retained,'root','owned',initial,retained+'changed'),false);
 for(const fields of [active,empty,explicit+tail,explicit+explicit,explicit.replace('port 0','port 514')])
  assert.equal(read(fields,'effective','empty',initial,initial),false);
 for(const fields of [explicit,empty,compact.replace('tcp\n','none\n'),active.replace('192.0.2.18','192.0.2.19')])
  assert.equal(read(fields,'effective','owned',initial,retained),false);
});
test('only read-only guard code and the two exact candidate commands',()=>{
 assert.throws(()=>telemetryRepeatInventory107('extra'));
 assert.equal(Object.isFrozen(telemetryRepeat107),true);
 assert.equal(telemetryRepeat107.change,'modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514');
 assert.equal(telemetryRepeat107.undo,'modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0');
 assert.doesNotMatch(guest,/\b(?:save|load|create|delete|modify|commit|submit)\b/);
});
test('mocked guest requires both full checkpoints, both saved reads and successful direct + recursive reads',
 {skip:!existsSync(bash)&&'Requires bash'},()=>{
 const snap=data=>'17.5.1.6 0.0.25 nominal Standalone '+[data,'ltm','net'].map(hash).join(' ');
 const script=guest.replace('/usr/bin/python -E',python+' -E')
  .replace('  telemetry_scope\n)','  final=1 && telemetry_scope\n)');
 assert.ok(script.includes('final=1 && telemetry_scope'));
 function run(fault='',phase='owned'){
  const now=phase==='empty'?initial:retained;
  const input=`set -eu
fault='${fault}'
final=0
fake_snap='${snap(now)}'
before='${snap(initial)}'
after="$fake_snap"
snapshot(){ if [[ $fault = snapshot || ( $fault = late-snapshot && $final = 1 ) ]];then echo "$fake_snap bad";else echo "$fake_snap";fi; }
digest(){ cat; }
sha256sum(){
 [[ "$*" == '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ $fault = saved || ( $fault = late-saved && $final = 1 ) ]];then echo bad;else echo '${hash('saved')}';fi
}
timeout(){
 case "$*" in
  '-k 1 30 tmsh -q -c cd /; list recursive')
   printf %s '${now}'
   [[ "$fault" != partial ]] ;;
  '-k 1 15 tmsh -q -c list analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port')
   if [[ "$fault" = field ]];then printf %s '${explicit}';else printf %s '${phase==='empty'?explicit:compact}';fi
   [[ "$fault" != effective ]] ;;
  *) return 1 ;;
 esac
}
${script}
if [[ $fault = network ]];then after='${snap(now).replace(hash('net'),hash('changed'))}';fake_snap="$after";fi
if [[ $fault = ltm ]];then after='${snap(now).replace(hash('ltm'),hash('changed'))}';fake_snap="$after";fi
if [[ $fault = absent ]];then before='${snap(absent)}';fi
if telemetry_repeat '${phase}' "$before" "$after" '${hash('saved')}';then exit 0;else exit 1;fi
`;
  const p=spawnSync(bash,['--noprofile','--norc','-s'],{input,encoding:'utf8',timeout:15000});
  assert.ifError(p.error);
  assert.equal(p.stderr,'',fault);
  assert.equal(p.stdout,'',fault);
  assert.equal(p.status,fault?1:0,fault);
 }
 run('','empty');
 run();
 for(const fault of ['field','snapshot','saved','late-saved','late-snapshot','partial','effective','network','ltm','absent'])run(fault);
});
