import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {editBatch,serviceBatch} from './wizard-ltm-qualification.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const helper=readFileSync(new URL('../lib/plan-defaults.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const keys='ltm node /Common/backend|ltm pool /Common/web|ltm virtual /Common/site';
const node='ltm node Common/backend {\n    address 192.0.2.17\n}';
const pool='ltm pool Common/web {\n    members {\n        Common/backend:18081 {\n            address 192.0.2.17\n        }\n    }\n}';
const unrelated='ltm node Common/backend2 {\n    address 192.0.2.19\n}\nltm pool /Other/web {\n    monitor /Other/test\n}\n';
const listing=unrelated+node+'\n'+pool+'\n';
const explicit=listing.replace('192.0.2.17\n}', '192.0.2.17\n    connection-limit 0\n}').replace('    }\n}\n','    }\n    monitor none\n}\n');
const fields='ltm pool /Common/web {\n    monitor none\n}\nltm node Common/backend {\n    connection-limit 0\n}\n';
function run(overrides={}){
 const r=spawnSync(bash,['--noprofile','--norc','-s'],{encoding:'utf8',windowsHide:true,
  env:{...process.env,LC_ALL:'C',keys,fields,read_rc:'0',query_rc:'0',...overrides,fixture:overrides.listing??listing},
  input:helper+'\n'+String.raw`
scoped_ltm(){ printf '%s' "$fixture"; return "$read_rc"; }
tmsh(){
 [[ $# = 3 && "$1" = -q && "$2" = -c && "$3" = 'cd /; list ltm node recursive connection-limit; list ltm pool recursive monitor' ]] || return 2
 printf '%s' "$fields"
 return "$query_rc"
}
scoped_defaults
`});
 assert.ifError(r.error);
 return r;
}
test('only targeted missing device-confirmed defaults are added, keeping unrelated bytes intact',{skip},()=>{
 for(const suffix of ['','\n','\n\n']){
  const r=run({listing:listing.trimEnd()+suffix});
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout,explicit.trimEnd()+suffix);
 }
 const changed=s=>s.replace('limit 0','limit 59').replace('monitor none','monitor Common/http');
 assert.equal(run({listing:changed(explicit),fields:changed(fields)}).stdout,changed(explicit));
 assert.equal(run({keys:'ltm virtual /Common/site',query_rc:'9'}).stdout,listing);
 assert.equal(run({keys:'ltm node /Common/created',fields:''}).stdout,listing);
 const member=listing.replace('17\n        }','17\n            monitor Common/http\n        }');
 assert.equal(run({listing:member}).stdout,member.replace('17\n}', '17\n    connection-limit 0\n}').replace('    }\n}\n','    }\n    monitor none\n}\n'));
});
test('incomplete, stale, duplicate and conflicting properties never emit partial inventory',{skip},()=>{
 for(const bad of [
  {read_rc:'1'},{query_rc:'1'},{fields:''},{keys:keys+'|ltm pool /Common/web'},
  {listing:listing+node},{listing:unrelated},{fields:fields+fields},
  {fields:fields.replace('monitor none','monitor Common/tcp')},
  {fields:fields.replace('connection-limit 0','connection-limit 1')},
  {fields:fields.replace('Common/backend','Other/backend')},
  {fields:fields.replace('monitor none','monitor none\n    monitor none')},
  {fields:fields.replace('monitor none','monitor none extra')},
  {fields:fields.replace('    monitor none','        monitor none')},
  {fields:fields.slice(0,-3)},{listing:listing.slice(0,-3)},
  {listing:explicit.replace('limit 0','limit 5')},
  {listing:explicit.replace('monitor none','monitor none\n    monitor none')}
 ]){
  const r=run(bad);
  assert.equal(r.status,1,r.stderr);
  assert.equal(r.stdout,'');
 }
});
test('the confirmed properties give Rust and WASM an explicit recovery for both edits',
 {skip:skip||(!existsSync(nativePath)&&'Requires native review')},async()=>{
 const {stdout}=run({listing:listing.slice(unrelated.length)});
 const change='modify ltm pool /Common/web monitor /Common/tcp\nmodify ltm node /Common/backend connection-limit 100';
 assert.deepEqual((await qualifyTransaction(stdout,change)).undo.split('\n').sort(),[
  'modify ltm node /Common/backend connection-limit 0','modify ltm pool /Common/web monitor none'
 ]);
});

test('the full service and edit keys select the same two defaults for the retained objects',
 {skip:skip||(!existsSync(nativePath)&&'Requires native review')},async()=>{
 const base='ltm pool Common/qa_origin {\n    members {\n        Common/qa_backend_a:pcsync-https {\n            address 198.18.78.4\n        }\n    }\n}\n';
 const names=text=>text.replaceAll('Common/backend','Common/studio_trial_node').replaceAll('Common/web','Common/studio_trial_pool');
 const fixture='ltm node Common/qa_backend_a {\n    address 198.18.78.4\n}\n'+base+
  names(listing.slice(unrelated.length)).replaceAll('192.0.2.17','192.0.2.167')+
  'ltm virtual Common/studio_trial_vip {\n    destination Common/198.18.77.6:18081\n    ip-protocol tcp\n    pool Common/studio_trial_pool\n    profiles {\n        Common/tcp { }\n    }\n    vs-index 9\n}\n';
 const proof=names(fields).replace('pool /Common','pool Common')+'ltm pool Common/qa_origin {\n    monitor none\n}\n';
 let inventory;
 for(const batch of [serviceBatch,editBatch]){
  const keys=compileProposal(batch).flatMap(r=>r.task==='Create virtual server'?
   [r.key,'ltm virtual-address /Common/198.18.77.6']:[r.key]).join('|');
  const r=run({listing:fixture,keys,fields:proof});
  assert.equal(r.status,0,r.stderr);
  assert.ok(r.stdout.includes(base));
  if(inventory)assert.equal(r.stdout,inventory);
  inventory=r.stdout;
 }
 const result=await qualifyTransaction(inventory,editBatch);
 assert.deepEqual(result.undo.split('\n').sort(),[
  'modify ltm node /Common/studio_trial_node connection-limit 0',
  'modify ltm pool /Common/studio_trial_pool monitor none',
  'modify ltm virtual /Common/studio_trial_vip pool /Common/studio_trial_pool'
 ]);
});
