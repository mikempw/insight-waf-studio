// Synthetic recursive listings. Exercise the guest's real digest pipeline,
// replacing only the read-only tmsh listing with fixture bytes. Feed the
// script over stdin to avoid truncating long -c arguments on Windows.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {compileProposal} from '../lib/verified-plan.mjs';
import {networkBatches} from './wizard-network-qualification.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const source=read('lib/plan-guest.sh');
const start=source.indexOf('\nother(){'),end=source.indexOf('\nexpected=$first',start);
assert.ok(start>=0&&end>start);
const digest=read('offline/src/probe.sh').split('\n').find(line=>line.startsWith('digest()'));
assert.ok(digest);
const keys=networkBatches.flatMap(compileProposal).flatMap(row=>row.create&&row.key.startsWith('net vlan ')?
 [row.key,'net fdb vlan '+row.object]:[row.key]).join('|');
const script=['set -o pipefail',digest,read('lib/plan-times.sh'),read('lib/plan-domain.sh'),source.slice(start,end),
 `tmsh(){
  [[ $# = 3 && $1 = -q && $2 = -c && $3 = 'cd /; list recursive' ]] || return 91
  printf '%s' "$listing" && [[ $complete = yes ]]
 }
 format=2
 if [[ $phase = original ]];then other original;else untouched_after;fi`].join('\n');

const base=`auth partition Common {
    default-route-domain 0
}
ltm virtual Common/qa_vip {
    last-modified-time 2026-12-23:11:23:00
    pool Common/qa_origin
}
net fdb vlan Common/qa_client {
}
net fdb vlan Common/qa_server { }
net route-domain Common/0 {
    id 0
    vlans {
        Common/http-tunnel
        Common/qa_client
        Common/qa_server
        Common/socks-tunnel
    }
}
net self Common/qa_front {
    address 198.18.77.1/29
    allow-service none
    vlan Common/qa_client
}
net self Common/qa_back {
    address 198.18.78.1/29
    vlan Common/qa_server
}
net vlan Common/qa_client {
    tag 4094
}
net vlan Common/qa_server {
    tag 4093
}
sys global-settings {
    hostname fixture.invalid
}
`;
const auto='        Common/studio_trial_auto\n';
const transit='        Common/studio_trial_transit\n';
const changed=base
 .replace('net route-domain Common/0',`net fdb vlan Common/studio_trial_auto { }
net fdb vlan Common/studio_trial_transit {
}
net route Common/studio_trial_route {
    gw 192.0.2.130
    network 203.0.113.0/24
}
net route-domain Common/0`)
 .replace('        Common/socks-tunnel\n','        Common/socks-tunnel\n'+auto+transit)
 .replace('net self Common/qa_front',`net route-domain Common/studio_trial_rd {
    id 241
}
net self Common/qa_front`)
 .replace('net vlan Common/qa_client',`net self Common/studio_trial_self {
    address 192.0.2.129/29
    allow-service none
    vlan Common/studio_trial_transit
}
net vlan Common/qa_client`)
 .replace('sys global-settings',`net vlan Common/studio_trial_auto {
    tag 4092
}
net vlan Common/studio_trial_transit {
    mtu 1492
    tag 4091
}
sys global-settings`);
const untouched=createHash('sha256').update(base.replace('2026-12-23:11:23:00','<device-time>')).digest('hex');
function run(input,phase='changed',complete='yes'){
 const result=spawnSync(bash,['--noprofile','--norc','-s'],
  {input:script+'\n',encoding:'utf8',windowsHide:true,timeout:20000,env:{...process.env,listing:input,keys,phase,complete,untouched}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result;
}

test('other() preserves the baseline after both VLANs, their FDBs, RD0 membership, self, route and domain',{skip},()=>{
 const original=run(base,'original');
 assert.equal(original.status,0);
 assert.equal(original.stdout,untouched+'\n');
 assert.equal(run(changed).status,0);
 assert.equal(run(changed.replace('2026-12-23:11:23:00','2026-12-23:11:24:00')).status,0);
 assert.notEqual(run(changed,'original').status,0);
 assert.notEqual(run(changed,'changed','no').status,0,'failed listing with valid bytes');
 // A text filter run first could silently replace the missing newline.
 assert.notEqual(run(base.slice(0,-1),'original').status,0,'truncated original listing');
 assert.notEqual(run(changed.slice(0,-1)).status,0,'truncated changed listing');
});

test('untouched_after() refuses unrelated configuration or incomplete implicit membership',{skip},()=>{
 for(const [from,to] of [
  ['default-route-domain 0','default-route-domain 241'],
  ['vlan Common/qa_server\n','vlan Common/studio_trial_transit\n'],
  ['allow-service none','allow-service all'],
  ['    tag 4094','    tag 42'],
  ['net fdb vlan Common/qa_client {\n','net fdb vlan Common/qa_client {\n    records { }\n'],
  ['        Common/qa_client\n',''],
  [auto,''],[transit,transit+transit],
  ['pool Common/qa_origin','pool Common/other'],
  ['hostname fixture.invalid','hostname changed.invalid'],
  ['sys global-settings','net vlan Common/studio_trial_auto_extra { }\nsys global-settings']
 ]){
  const drift=changed.replace(from,to);
  assert.notEqual(drift,changed);
  assert.notEqual(run(drift).status,0,from);
 }
});
