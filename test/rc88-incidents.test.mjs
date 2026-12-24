import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {confirmRetirement,inspectIncidents} from '../scripts/rc88-incidents.mjs';

test('a successful historical outcome is exact, paired and still denies deployment',()=>{
 const message={result:'INSPECTED',status:'RETIRED_UNVERIFIED',historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
 const tool={name:'bigip_lab_disposition_rc65',inputSchema:{type:'object',properties:{},additionalProperties:false}};
 const frames=()=>[{protocolVersion:'2025-11-25'},{tools:[tool]},
  {isError:false,content:[{type:'text',text:JSON.stringify(message)}]}]
  .map((result,i)=>JSON.stringify({jsonrpc:'2.0',id:[0,2,3][i],result})).join('\n');
 confirmRetirement(frames());
 for(const field of ['historicalRecoveryVerified','reentryAuthorized','deploymentEnabled']){
  message[field]=true;
  assert.throws(()=>confirmRetirement(frames()));
  message[field]=false;
 }
 assert.throws(()=>confirmRetirement(frames()+'\n'+frames()));
 assert.throws(()=>confirmRetirement(frames().replace('disposition','review')));
 assert.throws(()=>confirmRetirement(frames().replace('RETIRED_UNVERIFIED','RESTORED')));
});

test('no journal override or unrecognized action reaches the controller',()=>{
 const r=spawnSync(process.execPath,['scripts/rc88-incidents.mjs','check','private.sqlite'],{encoding:'utf8'});
 assert.equal(r.status,2);
 assert.equal(JSON.parse(r.stdout).deploymentEnabled,false);
 assert.doesNotMatch(r.stderr+r.stdout,/private.sqlite/);
});

test('attended preflight redacts the original and stops on drift',{skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync(tmpdir()+'/studio-incident-'),path=dir+'/private.sqlite';
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 writeFileSync(path,'fixture',{mode:0o600});
 const state={path,ids:[1n,2n,3n].map(n=>[0n,n,4n,5n,6n]),
  binding:{inventory:'private',journalDigest:'private',pair:[]},
  summary:{watermark:1,quarantined:2,dispositions:0,controllerHolds:0,recovery:{missingPlans:2}}};
 const read=()=>structuredClone(state);
 const report=await inspectIncidents(read,()=>{throw Error('private')});
 assert.equal(report.management,'INSTALLED_AUTHORITY_UNCONFIRMED');
 assert.equal(report.archive,'NOT_CHECKED');
 assert.equal(report.missingPlans,2);
 assert.equal(report.exclusiveWriterProven,false);
 assert.doesNotMatch(JSON.stringify(report),/private/);
 await assert.rejects(inspectIncidents(read,()=>{state.summary.dispositions++;throw Error('private')}));
});
