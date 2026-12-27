import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const helper=readFileSync(new URL('../lib/plan-domain.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const scope=name=>'net vlan /Common/'+name+'|net fdb vlan /Common/'+name;
const one=scope('studio_trial_auto');
const keys=[scope('studio_trial_transit'),one,'net route-domain /Common/studio_trial_rd','net self /Common/studio_trial_self'].join('|');
const member='        Common/studio_trial_auto\n';
const transit='        Common/studio_trial_transit\n';
const base=`ltm node Common/keep {
    address 192.0.2.110
}
net route-domain Common/0 {
    id 0
    vlans {
        Common/http-tunnel
        Common/qa_client
        Common/qa_server
        Common/socks-tunnel
    }
}
net route-domain Common/other {
    id 71
    vlans {
        Common/other_network
    }
}
sys global-settings {
    hostname fixture.invalid
}
`;
const changed=base.replace('        Common/qa_client',member+'        Common/qa_client')
 .replace('        Common/socks-tunnel',transit+'        Common/socks-tunnel');
const digest=x=>createHash('sha256').update(x).digest('hex');
function run(phase,input,targets=keys){
 const result=spawnSync(bash,['--noprofile','--norc','-c',helper+'\nset -o pipefail\nstudio_domain_listing "$phase" "$targets"'],
  {input,encoding:'utf8',windowsHide:true,env:{...process.env,phase,targets}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result;
}
function output(phase,input,targets){
 const result=run(phase,input,targets);
 assert.equal(result.status,0);
 return result.stdout;
}

test('RD0 membership projection retains every unrelated byte and matches only reviewed additions',{skip},()=>{
 assert.equal(output('original',base),base);
 assert.equal(output('changed',changed),base);
 assert.equal(output('changed',changed.replace(transit,''),one),base);
 assert.equal(output('changed',changed,'ltm node /Common/backend'),changed);
 assert.equal(output('original',base,'net route-domain /Common/studio_trial_rd'),base);
 for(const [from,to] of [
  ['hostname fixture.invalid','hostname drift.invalid'],
  ['Common/qa_client','Common/qa_client_backup'],
  ['        Common/qa_server\n',''],
  ['Common/other_network','Common/studio_trial_auto'],
  ['    id 0\n','    id 0\n    fw-enforced-policy Common/guard\n'],
  ['    hostname fixture.invalid','    hostname fixture.invalid   '],
  ['Common/qa_client','Common/studio_trial_auto_suffix']
 ]){
  const result=output('changed',changed.replace(from,to));
  assert.equal(result,base.replace(from,to));
  assert.notEqual(digest(result),digest(base));
 }
});

test('RD0 membership requires an exact one-to-one match with the fixed VLAN and FDB keys',{skip},()=>{
 for(const targets of [
  '',keys+'|'+one,keys.replace('net fdb vlan /Common/studio_trial_auto','net fdb vlan /Common/other'),
  'net vlan /Common/studio_trial_auto','net fdb vlan /Common/studio_trial_auto',
  keys+'|net route-domain /Common/0',one.replaceAll('/Common/','/Other/'),
  scope('http-tunnel'),scope('socks-tunnel'),scope('a.*'),scope('bad\\name')
 ])assert.notEqual(run('changed',changed,targets).status,0,targets);
 assert.notEqual(run('original',changed).status,0);
 assert.notEqual(run('unknown',base).status,0);
 for(const listing of [
  base,changed.replace(member,''),changed.replace(transit,''),changed.replace(member,member+member),
  changed.replace(member,'        Common/studio_trial_auto_suffix\n'),
  changed.replace(member,'        Other/studio_trial_auto\n'),
  changed.replace(member,'').replace('        Common/other_network\n',member),
  changed.replace(member,'    Common/studio_trial_auto\n'),
  changed.replace('        Common/http-tunnel\n',''),changed.replace('        Common/socks-tunnel\n',''),
  changed.replace('    id 0','    id 123'),changed.replace('    id 0','    id 0\n    id 0'),
  changed.replace('    vlans {','    vlans {\n    }\n    vlans {'),
  changed.replace('Common/0 {','Common/wrong {'),changed+base,
  changed.replace('    }\n}\n','}\n'),changed.slice(0,-1),changed+'STUDIO_DOMAIN_END\n'
 ])assert.notEqual(run('changed',listing).status,0,listing);
});
