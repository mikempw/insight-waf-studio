// Synthetic recursive listings for the observed 1.1 link activation.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';

const helper=readFileSync(new URL('../lib/plan-media.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const first='/Common/studio_trial_interface,1.1',both=first+'|/Common/other,1.2';
const speed='    media-active 10000T-FD\n';
const port=(id,active)=>`net interface ${id} {
    description "keep media-active 10000T-FD"
    media auto
${active}    mtu 1500
}
`;
const listing=(a,b)=>`net interface mgmt {
    media-active 1000T-FD
}
${port('1.1',a)}${port('1.10',speed)}${port('1.2',b)}net vlan Common/studio_trial_interface {
    interfaces {
        1.1 {
            untagged
        }
    }
}
sys global-settings {
    hostname fixture.invalid
}
`;
const changed=listing(speed,speed);
function run(refs,input=changed){
 const r=spawnSync(bash,['--noprofile','--norc','-c',helper+'\nset -o pipefail\nstudio_media_listing "$refs" < <(printf %s "$fixture")'],
  {encoding:'utf8',env:{...process.env,refs,fixture:input},timeout:10000,windowsHide:true});
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 return r;
}
test('only the single observed media line on each targeted interface is projected',{skip},()=>{
 for(const [refs,expected] of [[first,listing('',speed)],[both,listing('','')]]){
  const r=run(refs);
  assert.equal(r.status,0);
  assert.equal(r.stdout,expected);
 }
 const drift=s=>s.replace('mtu 1500','mtu 1492  ').replace('untagged','tagged').replace('fixture.invalid','drift.invalid');
 const result=run(first,drift(changed));
 assert.equal(result.status,0);
 assert.equal(result.stdout,drift(listing('',speed)));
});
test('interface projection rejects missing, duplicate, nested and ambiguous observations',{skip},()=>{
 for(const input of [
  listing('',speed),listing(speed,''),listing(speed+speed,speed),
  listing('    media-active 1000T-FD\n',speed),listing(speed+'    media-active 1000T-FD\n',speed),
  listing('    nested {\n'+speed+'    }\n',speed),listing('    '+speed,speed),
  listing(speed.replace('FD','FD '),speed),changed+port('1.1',speed),
  changed.replace('net interface 1.1 {','net interface 1.3 {'),
  changed.replace('net interface 1.1 {','net interface  1.1 {'),
  changed.replace('    mtu 1500\n}\n',''),changed.slice(0,-1),changed+'STUDIO_MEDIA_END\n'
 ])assert.notEqual(run(both,input).status,0,input);
});
test('interface references must be unique absolute Common names paired with data ports',{skip},()=>{
 for(const refs of ['',first+'|',first+'|'+first,first+'|/Common/other,1.1',first+'|/Common/studio_trial_interface,1.2',
  'Common/name,1.1','/Other/name,1.1','/Common/name,mgmt','/Common/name,1.01','/Common/name,1.1,1.2',
  '/Common/../name,1.1','/Common/name,1.1\n','/Common/bad\\name,1.1'])
  assert.notEqual(run(refs).status,0,refs);
});

test('two stable post-link observations are required before retaining a port', {skip},()=>{
 for(const state of ['ok','absent','flap']){
  const result=spawnSync(bash,['-c',`set -o pipefail
${helper}
stable_virtual_time(){ cat; }
digest(){ sha256sum | cut -c1-64; }
ticks=0
sleep(){ ticks=$((ticks+1)); }
tmsh(){
 if [[ $state = absent || $ticks = 0 || $state = flap && $((ticks%2)) = 0 ]];then
  printf '%s' "$inactive"
 else
  printf '%s' "$active"
 fi
}
wait_interfaces && [[ $ticks = 2 ]]`],{encoding:'utf8',env:{...process.env,interface_refs:first,state,active:port('1.1',speed),inactive:port('1.1','')}});
  assert.equal(result.status===0,state==='ok',result.stderr);
 }
});
