import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {hash} from '../lib/live-verify.mjs';
import {qualifyTransaction,modelListing,normalizeStandaloneSelf} from '../lib/verified-plan.mjs';
import {networkBatches} from './wizard-network-qualification.mjs';
import {selfFlags,selfProbe} from './attended-self.mjs';

const header='net self Common/qa_front {\n    address 198.18.77.1/29\n';
const local='    traffic-group Common/traffic-group-local-only\n';
const footer='    vlan Common/qa_client\n}\n';
const raw=header+local+footer;
const standalone='17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3);
const linux={skip:process.platform!=='linux'};
function run(input,status='0'){
 const script='tmsh(){\n'+
  ' [[ $# == 3 && $1 == -q && $2 == -c && $3 == "cd /; list net self recursive" ]] || return 2\n'+
  ' echo confidential >&2\n printf "%s" "$input"\n return "$status"\n}\n'+selfProbe;
 const result=spawnSync('/bin/bash',['-c',script],{encoding:'utf8',timeout:3000,env:{input,status,PATH:'/usr/bin:/bin'}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 assert.doesNotMatch(result.stdout,/confidential|198\.18|Common/);
 return result;
}
test('isolated self IP probe returns only enum flags from a single bounded read',linux,()=>{
 const basic=['SELF_ADDRESS','SELF_VLAN'];
 assert.deepEqual(selfFlags(run(header+footer)),basic);
 const unrelated='net self Other/qa_front {\n    description confidential\n}\n';
 const backend=raw.replace('qa_front','qa_back').replace('77.1','78.1').replace('qa_client','qa_server');
 assert.deepEqual(selfFlags(run(unrelated+raw+backend)),[...basic,'SELF_GROUP_LOCAL']);
 const extra=header+local+'    allow-service none\n    floating disabled\n    service-policy confidential\n'+
  '    description confidential\n    app-service none\n    unknown confidential\n'+footer;
 assert.deepEqual(selfFlags(run(extra.replaceAll(' Common/',' /Common/'))),[...basic,'SELF_GROUP_LOCAL','SELF_SERVICE_NONE',
  'SELF_FLOATING_DISABLED','SELF_POLICY','SELF_DESCRIPTION','SELF_APP_SERVICE','SELF_OTHER']);
 const other=header+'    traffic-group confidential\n    allow-service {\n        confidential\n    }\n    floating enabled\n'+footer;
 assert.deepEqual(selfFlags(run(other)),[...basic,'SELF_GROUP_OTHER','SELF_SERVICE_OTHER','SELF_FLOATING_OTHER']);
});
test('wrong object, duplicates, partial output and failed reads are held without leaking values',linux,()=>{
 for(const bad of [raw+raw,raw.slice(0,-2),raw.replace('qa_front','qa_back'),raw.replace('qa_client','qa_server'),
  raw.replace('77.1','77.2'),raw.replace(local,local+local),header+'    description '+'x'.repeat(1024)+'\n'+footer,'']){
  const reply=run(bad);
  assert.equal(reply.stdout,'');
  assert.throws(()=>selfFlags(reply),/SELF_DIAGNOSTIC_UNCONFIRMED/);
 }
 assert.throws(()=>selfFlags(run(raw,'1')),/SELF_DIAGNOSTIC_UNCONFIRMED/);
});
test('unexpected output cannot escape the diagnostic allowlist',()=>{
 for(const stdout of ['','SELF_ADDRESS','SELF_ADDRESS\nSELF_VLAN\nconfidential',
  'SELF_ADDRESS\nSELF_VLAN\nSELF_ADDRESS','SELF_ADDRESS\nSELF_VLAN\nSELF_GROUP_LOCAL\nSELF_GROUP_OTHER'])
  assert.throws(()=>selfFlags({status:0,stdout}),/^Error: SELF_DIAGNOSTIC_UNCONFIRMED$/);
});
test('controller projection is limited to the exact standalone build and simple local-only self IPs',()=>{
 for(const s of [standalone,standalone.replace('nominal','minimum')]){
  assert.equal(normalizeStandaloneSelf(raw,s),header+footer);
  assert.equal(normalizeStandaloneSelf(raw.replace('group Common','group /Common'),s),header+footer);
 }
 for(const s of [undefined,standalone.replace('Standalone','In Sync'),standalone.replace('17.5','17.1'),
  standalone.replace('0.0.25','0.0.26'),'Standalone'])
  assert.equal(normalizeStandaloneSelf(raw,s),raw);
 for(const text of [raw.replace('net self','ltm virtual'),raw.replace('local-only','1'),
  raw.replace(local,local+local),header+local+'    floating disabled\n'+footer,raw.replace('qa_front','qa_front/B')])
  assert.equal(normalizeStandaloneSelf(text,standalone),text);
});
test('synthetic standalone route resolves the existing local-only self IP only after projection',
 {skip:!existsSync(nativePath)},async()=>{
 const before='net vlan Common/qa_client { tag 3290 interfaces { 1.1 { untagged } } }\n'+raw;
 const route='create net route /Common/studio_trial_route network 203.0.113.0/24 gw 198.18.77.2';
 await assert.rejects(qualifyTransaction(before,route),/RUST_UNMODELED_FIELD/);
 assert.ok((await qualifyTransaction(before,networkBatches[0])).undo);
 const result=await qualifyTransaction(before,route,standalone);
 assert.equal(result.undo,'delete net route /Common/studio_trial_route');
 assert.equal(result.baseline,hash(before));
 assert.equal(result.modeled,hash(modelListing(before.replace(local,''))));
 assert.ok(result.risks.some(r=>r.code==='SELF_LOCAL_GROUP'));
 const explicit=await qualifyTransaction(before.replace('group Common','group /Common'),route,standalone);
 assert.notEqual(explicit.baseline,result.baseline);
 assert.equal(explicit.modeled,result.modeled);
 const plain=await qualifyTransaction(before.replace(local,''),route,standalone);
 assert.ok(!plain.risks.some(r=>r.code==='SELF_LOCAL_GROUP'));
 await assert.rejects(qualifyTransaction(before,route,standalone.replace('Standalone','In Sync')),/RUST_UNMODELED_FIELD/);
 await assert.rejects(qualifyTransaction(before.replace('local-only','1'),route,standalone),/RUST_UNMODELED_FIELD/);
});
