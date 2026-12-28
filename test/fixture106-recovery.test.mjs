// Synthetic listings only. Never invoke cleanupFixture or the guest transport.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {cleanupProgram} from './fixture106-recovery.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const objects=['ltm virtual Common/qa_vip','ltm pool Common/qa_origin',
 'ltm node Common/qa_backend_b','ltm node Common/qa_backend_a',
 'net self Common/qa_back','net self Common/qa_front',
 'net vlan Common/qa_server','net vlan Common/qa_client'];
const remove='remove=('+objects.map(s=>"'delete "+s.replace(' Common/',' /Common/')+"'").join(' ')+')';
const running=`sys software update {
    errors 3
}
net route-domain Common/0 {
    vlans {
    }
}
net interface 1.1 {
}
net interface 1.2 {
}
`;
const prior=running.replace('errors 3','errors 2');
const listing=running.replace('    vlans {','    vlans {\n        Common/qa_client\n        Common/qa_server')
 .replaceAll(/net interface 1\.\d \{/g,'$&\n    media-active 10000T-FD')+
 'net fdb vlan Common/qa_client { }\nnet fdb vlan Common/qa_server { }\n'+
 objects.map(s=>s+' {\n'+(s==='ltm pool Common/qa_origin'?'    state up\n    state up\n':'')+'}\n').join('');
const raw=s=>hash(s.replaceAll('state up','state down'));
const ref={name:'F5BIGIP1',modules:'asm,ltm',running:hash(running),saved:hash('synthetic\n'),boot:hash('boot')};
const cleanup={side:'1',dirty:raw(listing),prior:hash(prior),journal:hash('journal')};
const script=cleanupProgram(ref,cleanup);

test('only the eight fixed reversals can be validated and submitted under the guard',()=>{
 assert.deepEqual(script.split('\n').filter(s=>s.startsWith('remove=')),[remove]);
 assert.match(script,/commit_priority\(\) \(\n  \(\( \$# == 8 \)\) \|\| exit 1/);
 assert.ok(script.includes('test "$boot" = '+ref.boot+' || exit 81'));
 assert.ok(script.includes('[[ $healthy = 2 ]] || exit 78'));
 assert.equal(script.match(/result=\$\(commit_priority "\$\{remove\[@\]\}"\)/g)?.length,1);
 assert.ok(script.endsWith(`proof || exit 82
expected=$(snapshot) && guard_submission && batch "\${remove[@]}" && guard_submission && proof || exit 83
echo READY
IFS= read -r -u 3 -t 85 verb && [[ $verb = CLEANUP ]] && proof && guard_submission || exit 84
result=$(commit_priority "\${remove[@]}") && [[ $result = CLEAN ]] || exit 85
expected=$(snapshot) && [[ $(awk '{print $5}' <<< "$expected") = "$original" ]] && guard_submission || exit 86
echo RESTORED
)`));
 assert.ok(!/\b(?:modify sys software update|save sys config)\b/.test(script));
});

test('other targets, invalid references and duplicate baselines are refused',()=>{
 const reject=(r,c)=>assert.throws(()=>cleanupProgram({...ref,...r},{...cleanup,...c}),/FIXTURE_HOLD/);
 reject({name:'F5BIGIP2'});
 reject({modules:'apm,ltm'});
 for(const side of ['2',1,undefined])reject({},{side});
 for(const value of [null,undefined,42,'f'.repeat(63),'A'.repeat(64),'0'.repeat(64)+'\nexit 0']){
  for(const k of ['running','saved','boot'])reject({[k]:value});
  for(const k of ['dirty','prior','journal'])reject({},{[k]:value});
 }
 reject({},{dirty:cleanup.prior});
 reject({},{dirty:ref.running});
 reject({},{prior:ref.running});
});

const windows=process.platform==='win32';
const bash=windows?join(process.env.ProgramFiles||'C:\\Program Files','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Bash not installed';
function shell(input,syntax=false){
 const env=windows?{SystemRoot:process.env.SystemRoot,PATH:join(process.env.SystemRoot,'System32')}:{PATH:'/usr/bin:/bin'};
 const r=spawnSync(bash,['--noprofile','--norc',syntax?'-n':'-s'],
  {input,env,windowsHide:true,encoding:'utf8',timeout:15000});
 assert.ifError(r.error);
 assert.equal(r.status,0,r.stderr);
 return r.stdout;
}
test('Bash parses the entire generated guest program without executing it',{skip},()=>{
 shell(script,true);
});

test('the prior projection only accepts errors 2 to 3 and preserves the current raw digest',{skip},()=>{
 // Run only the read-only proof, replacing both external data sources
 // with builtins. No guest, filesystem configuration, lock or transaction.
 const proof=script.slice(script.indexOf('\noriginal='+ref.running),script.indexOf('\nfor i in {1..30};do proof'));
 assert.ok(proof.includes('\nproof(){')&&proof.endsWith('\n}'));
 const harness=`set -o pipefail
PATH=/usr/bin:/bin
tmsh(){ [[ "$*" = '-q -c cd /; list recursive' ]] && printf '%s' "$fixture"; }
sha256sum(){ [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] && echo synthetic; }
digest(){ command sha256sum | awk '{print $1}'; }
${proof}
`;
 const cases=[
  [listing,true],
  [listing,false,'prior='+hash('unrelated')],
  [listing,false,'original='+hash(prior)],
  [listing,false,'saved='+hash('other')],
  [listing,false,'dirty='+hash(listing)],
  [listing.replace('state up','state down'),false],
  // Even when the projected current image matches, only this counter
  // on this object may differ from the previous image by exactly 2 to 3.
  [listing.replace('errors 3','errors 4'),false,
   'original='+hash(running.replace('errors 3','errors 4'))+' prior='+hash(running)],
  [listing.replace('errors 3','errors 2'),false,
   'original='+hash(prior)+' prior='+hash(running)],
  [listing.replace('sys software update','sys unrelated'),false,
   'original='+hash(running.replace('sys software update','sys unrelated'))+
   ' prior='+hash(prior.replace('sys software update','sys unrelated'))],
  [listing.replace('ltm node Common/qa_backend_b {\n}\n',''),false],
  [listing.replace('Common/qa_vip','Common/other'),false],
  [listing+'sys unrelated {\n    errors 3\n}\n',false]
 ];
 // Refresh the dirty reference on malformed listings so the projections,
 // monitor count and restricted counter comparison must reject them too.
 const checks=cases.map(([s,ok,override=''],i)=>`(
fixture='${s}'
dirty=${raw(s)}
${override}
if proof;then echo ${i}:yes;else echo ${i}:no;fi
)`).join('\n');
 assert.deepEqual(shell(harness+checks+'\n').trim().split(/\r?\n/),
  cases.map(([,ok],i)=>i+':'+(ok?'yes':'no')));
});

test('only the exact NTP fixture and otherwise unchanged baseline allow the nine-command cleanup',{skip},()=>{
 const current=running+'sys ntp { }\n';
 const post=listing+'sys ntp {\n    servers { 198.18.78.4 }\n}\n';
 for(const data of [post,post.replace('.78.4','.78.5'),post.replace('errors 3','errors 4'),listing]){
  const program=cleanupProgram({...ref,running:hash(current)},{...cleanup,prior:hash(current),dirty:raw(data)},true);
  shell(program,true);
  assert.ok(program.includes(remove.replace('remove=(', "remove=('modify sys ntp servers none' ")));
  const proof=program.slice(program.indexOf('\noriginal='+hash(current)),program.indexOf('\nfor i in {1..30};do proof'));
  const result=shell(`set -o pipefail
PATH=/usr/bin:/bin
tmsh(){ printf '%s' '${data}'; }
sha256sum(){ [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] && echo synthetic; }
digest(){ command sha256sum | awk '{print $1}'; }
${proof}
if proof; then echo PASS; else echo BLOCK;fi
`);
  assert.equal(result.trim(),data===post?'PASS':'BLOCK');
 }
});

test('URL category cleanup binds the APM trial and both exact generated objects',{skip},()=>{
 const post=listing+'ltm classification category Common/qa_category { }\nltm classification url-category Common/qa_category { }\n'+
  'sys url-db url-category Common/qa_category {\n    cat-id 0\n    cat-number 1920\n    display-name qa\n    f5-id 17020\n    is-custom true\n}\n';
 const target={...ref,name:'F5BIGIP2',modules:'apm,ltm'};
 for(const data of [post,post.replace('17020','17021'),post.replace('qa_category','another'),post.replace('errors 3','errors 4'),listing]){
  const args={...cleanup,side:'2',prior:ref.running,dirty:raw(data)};
  assert.throws(()=>cleanupProgram(ref,args,false,true));
  const program=cleanupProgram(target,args,false,true);
  shell(program,true);
  assert.ok(program.includes(remove.replace('remove=(', "remove=('delete sys url-db url-category /Common/qa_category' ")));
  const proof=program.slice(program.indexOf('\noriginal='+ref.running),program.indexOf('\nfor i in {1..30};do proof'));
  const result=shell(`set -o pipefail
PATH=/usr/bin:/bin
tmsh(){ printf '%s' '${data}'; }
sha256sum(){ [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] && echo synthetic; }
digest(){ command sha256sum | awk '{print $1}'; }
${proof}
if proof; then echo PASS; else echo BLOCK;fi
`);
  assert.equal(result.trim(),data===post?'PASS':'BLOCK');
 }
});

test('partition cleanup on APM requires both generated sandboxes, empty partition and exact folder',{skip},()=>{
 const post=listing+"apm resource sandbox qa_studio/citrix-client-package {\n    base-uri /qa_studio/public/citrix\n    description \"Sandbox for Citrix client package files\"\n    partition qa_studio\n}\napm resource sandbox qa_studio/hosted-content {\n    base-uri /qa_studio/public/share\n    description \"Sandbox for static contents\"\n    partition qa_studio\n}\nauth partition qa_studio { }\nsys folder qa_studio {\n    device-group none\n    inherited-devicegroup true\n    inherited-traffic-group true\n    traffic-group Common/traffic-group-1\n}\n";
  'sys url-db url-category Common/qa_category {\n    cat-id 0\n    cat-number 1920\n    display-name qa\n    f5-id 17020\n    is-custom true\n}\n';
 const target={...ref,name:'F5BIGIP2',modules:'apm,ltm'};
 for(const data of [post,post.replace('citrix-client','other'),post.replace('hosted-content','other'),post.replace('qa_studio','another'),post.replace('device-group none','device-group other'),post.replace('errors 3','errors 4'),listing]){
  const args={...cleanup,side:'2',prior:ref.running,dirty:raw(data)};
  assert.throws(()=>cleanupProgram(ref,args,false,false,true));
  const program=cleanupProgram(target,args,false,false,true);
  shell(program,true);
  assert.ok(program.includes(remove.replace('remove=(', "remove=('delete auth partition qa_studio' ")));
  const proof=program.slice(program.indexOf('\noriginal='+ref.running),program.indexOf('\nfor i in {1..30};do proof'));
  const result=shell(`set -o pipefail
PATH=/usr/bin:/bin
tmsh(){ printf '%s' '${data}'; }
sha256sum(){ [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] && echo synthetic; }
digest(){ command sha256sum | awk '{print $1}'; }
${proof}
if proof; then echo PASS; else echo BLOCK;fi
`);
  assert.equal(result.trim(),data===post?'PASS':'BLOCK');
 }
});
