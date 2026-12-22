import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

test('shipped WASM explains first-use residue and keeps native recovery unverified',async()=>{
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const original='sys global-settings { hostname lab.example.invalid }';
 for(const [key,body] of [
  ['analytics global-settings','offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514'],
  ['sys provision sslo','level nominal']
 ]){
  for(const strict of [true,false])for(const mode of [1,7]){
   const change=mode===1?key+' { '+body+' }':'modify '+key+' '+body;
   for(const present of [true,false]){
    const base=original+(present?'\n'+key+' { }':'');
    await c.onmessage({data:{mode,strict,base,network:'',change,target:'17.5.1.6'}});
    const r=c.result;
    assert.equal(r.native_verified,false);
    const warning=r.findings.find(f=>f.message.includes('absent from the baseline'));
    assert.equal(Boolean(warning),!present);
    if(!present){
     assert.equal(r.rollback_gate.verified,false);
     assert.equal(r.change_report.decision,'BLOCK');
     assert.match(warning.remediation,/isolated VE/);
    }
   }
  }
 }
});
