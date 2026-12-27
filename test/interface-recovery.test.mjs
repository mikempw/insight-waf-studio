// Synthetic listings only. Never opens a device transport or a real journal.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {interfaceBatch} from './wizard-network-qualification.mjs';
import {hash} from '../lib/live-verify.mjs';
import {projectInterface,recoveryScript} from './interface-recovery.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const domain=readFileSync(new URL('../lib/plan-domain.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const keys='net vlan /Common/studio_trial_interface|net fdb vlan /Common/studio_trial_interface';
const base=`net route-domain Common/0 {
    id 0
    vlans {
        Common/http-tunnel
        Common/socks-tunnel
    }
}
sys global-settings {
    hostname example.invalid
}
`;
const vlan=`net vlan Common/studio_trial_interface {
    dag-adjustment none
    fwd-mode l3
    if-index 320
    interfaces {
        1.1 {
            untagged
        }
    }
    tag 4094
}
`;
const member='        Common/studio_trial_interface\n';
const fdb='net fdb vlan Common/studio_trial_interface {\n}\n';
const dirty=fdb+base.replace('    }\n',member+'    }\n')+vlan;
const ref={name:'F5BIGIP1',target:hash('sandbox'),boot:hash('boot'),running:hash(base),saved:hash('saved'),modules:'asm,ltm'};
const original='17.5.1.6 0.0.25 nominal Standalone '+[ref.running,hash('scoped'),hash('before')].join(' ');
const changed=original.replace(ref.running,hash(dirty)).replace(hash('before'),hash('after'));
const plan={target:ref.target,actor:hash('attended'),kind:'wizard-v1',format:2,boot:ref.boot,untouched:ref.running,
 original,baseline:hash('baseline'),change:interfaceBatch,undo:'delete net vlan /Common/studio_trial_interface'};
const row=(changes={},stage='DISPATCHING')=>({id:hash('receipt'),stage,target:ref.target,plan:JSON.stringify({...plan,...changes})});
const run=(cmd,env={},input='')=>spawnSync(bash,['--noprofile','--norc','-c',cmd],
 {input,encoding:'utf8',windowsHide:true,timeout:10000,env:{...process.env,...env}});

test('recovery binds only the original attended trial and a complete receipt if available',()=>{
 assert.ok(recoveryScript(ref,row()).includes("undo='"+plan.undo+"'"));
 for(const stage of ['RETAINED','RESTORING']){
  assert.throws(()=>recoveryScript(ref,row({},stage)));
  assert.ok(recoveryScript(ref,row({changed,after:hash('after')},stage)).includes(changed));
 }
 for(const alter of [{change:interfaceBatch.replace('1.1','1.2')},{actor:hash('other')},{kind:'other'},
  {format:1},{boot:hash('new boot')},{target:hash('other')},{untouched:hash('other')},{undo:plan.undo+'x'},
  {original:changed},{changed},{after:hash('something')},{changed:original,after:hash('something')}])
  assert.throws(()=>recoveryScript(ref,row(alter)));
 for(const stage of ['REVIEWED','RESTORED','SUPERSEDED','COVERED'])assert.throws(()=>recoveryScript(ref,row({},stage)));
});

test('the sole removable delta is the fixed singleton VLAN, empty FDB and one RD0 membership',{skip},()=>{
 const project=input=>run('set -o pipefail\n'+domain+'\nstudio_domain_listing changed "$keys" | '+projectInterface,{keys},input);
 for(const input of [dirty,dirty.replace(fdb,''),dirty.replace('{\n}\n','{ }\n')]){
  const r=project(input);
  assert.ifError(r.error);
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout,base);
 }
 for(const input of [dirty+vlan,dirty+fdb,dirty.replace(vlan,''),dirty.replace(member,''),dirty.replace(member,member+member),
  dirty.replace(fdb,fdb.replace('}','    records { }\n}')),dirty.replace('untagged','tagged'),
  dirty.replace('1.1 {','1.2 {\n            untagged\n        }\n        1.1 {'),
  dirty.replace('1.1 {','1.2 {'),dirty.replace('fwd-mode l3','fwd-mode l2'),dirty.replace('none','enabled'),
  dirty.replace('320','0'),dirty.replace('4094','4095'),dirty.replace('4094','1\n    tag 4094'),
  dirty.replace('    tag 4094\n',''),dirty.replace('    tag','    mtu 1450\n    tag'),dirty.trimEnd()]){
  const r=project(input);
  assert.ifError(r.error);
  assert.notEqual(r.status,0);
 }
 assert.notEqual(project(dirty.replace('example.invalid','changed.invalid')).stdout,base);
});

// Exercise the actual recovery decision and handshake with synthetic Bash
// functions. Only the final, fixed decision block runs. No SSH binary runs.
const simulation=`set -o pipefail
${domain}
${['plan-interface','plan-media'].map(n=>readFileSync(new URL('../lib/'+n+'.sh',import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n')}
mode=PTY
boot=${ref.boot}
digest(){ command sha256sum | cut -c1-64; }
snapshot(){ printf '%s' "$expected"; }
sha256sum(){ printf '%s' "$savedBytes"; }
guard_submission(){ same "$expected"; }
tmsh(){
 case "$*" in
  *"list sys provision level"*) printf 'sys provision asm {\\n level nominal\\n}\\nsys provision ltm {\\n level nominal\\n}\\n';;
  *"list recursive"*) printf '%s' "$listing";;
  *"list net vlan recursive"*|*"list net route-domain recursive"*) return 0;;
  *) return 1;;
 esac
}
scoped_ltm(){ if [[ $expected = "$original" ]];then printf '%s' "$baseBytes";else printf 'after';fi; }
interactive_check(){ [[ $1 = '${plan.undo}' && $# = 1 && $validate = yes ]] && echo CLEAN; }
commit_priority(){ [[ $1 = '${plan.undo}' && $# = 1 ]] && echo COMMIT >&2 && echo CLEAN; }
`;
function simulate(env={},verb='RESTORE',journal=row()){
 const source=recoveryScript(ref,journal);
 const begin=source.indexOf("\n(\noriginal='");
 assert.ok(begin>0);
 const result=run(simulation+source.slice(begin),{first:changed,listing:dirty,savedBytes:'saved',baseBytes:'baseline',validate:'yes',...env},verb+'\n');
 assert.ifError(result.error);
 return result;
}
test('recovery never commits on clean state, drift, failed validation or missing controller confirmation',{skip},()=>{
 const syntax=run('bash -n',{},recoveryScript(ref,row()));
 assert.equal(syntax.status,0,syntax.stderr);
 const clean=simulate({first:original});
 assert.equal(clean.status,0,clean.stderr);
 assert.equal(clean.stdout,'CLEAN\n');
 assert.equal(clean.stderr,'');
 for(const result of [simulate({validate:'no'}),simulate({savedBytes:'different'}),simulate({first:changed.replace(hash('scoped'),hash('other'))}),
  simulate({listing:dirty.replace('example.invalid','changed.invalid')}),simulate({},'CLOSE'),
  simulate({},'RESTORE',row({changed,after:hash('different')}))]){
  assert.notEqual(result.status,0);
  assert.equal(result.stderr,'');
 }
 for(const entry of [row(),row({changed,after:hash('after')},'RESTORING')]){
  const recovered=simulate({},'RESTORE',entry);
  assert.equal(recovered.status,0,recovered.stderr);
  assert.equal(recovered.stdout,'READY\nCLEAN\n');
  assert.equal(recovered.stderr,'COMMIT\n');
 }
 const drift=simulate({baseBytes:'different'});
 assert.notEqual(drift.status,0);
 assert.equal(drift.stderr,'COMMIT\n');
 assert.equal(drift.stdout,'READY\n');
});
