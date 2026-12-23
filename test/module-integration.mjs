import {expandedCases} from './rc30-campaigns.mjs';
import {services} from './rc30-modes.mjs';
import {matrix,boundaries} from './rc30-virtual.mjs';
import {dnsFixtures} from './ve-corpus.mjs';
// Run on Linux after installing the locked CLI per START-HERE.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {serviceCases,variantCases,webCases} from './ltm-service.mjs';
import {repairCases} from './ltm-repairs.mjs';
import {buildAccess} from './rc29-access.mjs';
import {bound,plain,rc29Cases,poolCases,listenerCases} from './rc29-service.mjs';
import {networkCases} from './rc29-network.mjs';
import {preflight} from './ve-qualification.mjs';

test('strict Rust baseline and inverse for all attended transaction fixtures',()=>{
 const base='sys global-settings { hostname lab.example.invalid }\n';
 for(const extended of [false,true,'https','isolated','vlan','dual','dual-tls']){
   assert.equal(preflight(base,extended),extended==='vlan'?'READY_FOR_REVIEW':'REVIEW');
   assert.throws(()=>preflight(base+'ltm node /Common/collision { address 192.0.2.7 }\n',extended));
 }
});
for(const [name,command,codes] of [
 ['ASM','waf examples/waf/proposed.json --previous examples/waf/baseline.json',['WAF_TRANSPARENT','WAF_BLOCK_DISABLED','WAF_MODE_CHANGE']],
 ['iRules','irule examples/shop.tcl --config examples/bigip.conf',['UNRESOLVED','IRULE_STATIC']],
 ['HA','review examples/jobs/ha.json',['SYNC_DRIFT']]
]){
 test(name+' surfaces expected review findings without native assurance',()=>{
   const result=spawnSync('bin/linux-x86_64/bigip-offline',command.split(' '),{cwd:'offline',encoding:'utf8'});
   const report=JSON.parse(result.stdout);
   assert.equal(report.status,'REVIEW');
   assert.notEqual(report.native_verified,true);
   for(const code of codes)assert.ok(report.findings.some(f=>f.code===code));
 });
}

test('locked Rust CLI matches the browser model for all LTM service fixtures',async()=>{
 const folder=mkdtempSync(join(tmpdir(),'ltm-cli-'));
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
 const file=join(folder,'base.conf');
 try{
   writeFileSync(file,base,{mode:0o600});
   for(const {module,text} of [...serviceCases,...variantCases,...webCases,...repairCases,...rc29Cases,...networkCases,...poolCases,...listenerCases,...plain.cases,...bound.cases,...buildAccess(repairCases,s=>s).cases,...dnsFixtures(),...matrix,...boundaries,...services,...expandedCases()]){
     const target='17.5.1.6';
     const candidate=join(folder,'candidate.conf');
     writeFileSync(candidate,text,{mode:0o600});
     const cli=spawnSync('offline/bin/linux-x86_64/bigip-offline',['merge',file,candidate,'--strict','--target',target],
       {encoding:'utf8',timeout:10000});
     assert.ifError(cli.error);
     const result=JSON.parse(cli.stdout);
     await context.onmessage({data:{mode:1,strict:true,base,change:text,target,network:''}});
     for(const key of ['status','forward_status','native_verified']){
       assert.equal(result[key],context.result[key],module+' '+key);
     }
     assert.equal(result.rollback_gate.verified,context.result.rollback_gate.verified,module);
     assert.deepEqual(result.findings.map(f=>f.code),Array.from(context.result.findings,f=>f.code),module);
   }
 }finally{rmSync(folder,{recursive:true,force:true})}
});
