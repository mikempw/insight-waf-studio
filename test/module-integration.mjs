// Run on Linux after installing the locked CLI per START-HERE.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {preflight} from './ve-qualification.mjs';

test('strict Rust baseline and inverse for both attended fixture sizes',()=>{
 const base='sys global-settings { hostname lab.example.invalid }\n';
 for(const extended of [false,true]){
   assert.equal(preflight(base,extended),'REVIEW');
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
