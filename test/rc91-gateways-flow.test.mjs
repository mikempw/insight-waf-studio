// Request paths are static configuration comparisons. No packets are sent.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {gatewaysExamples} from '../public/rc91-gateways-examples.mjs';
import {gatewaycustomExamples} from './rc91-gatewaycustom-examples.mjs';
import {vsixExamples} from '../public/rc91-vsix-examples.mjs';
import {vsixcustomExamples} from './rc91-vsixcustom-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
for(const [rows,source,destination,http,tls,vlan,primary,secondary,width=24] of [
 [vsixExamples(),'2001:db8:91::11','2001:db8:91::90',80,443,'/Common/vsix91_outside','2001:db8:92::2','2001:db8:92::3',64],
 [vsixcustomExamples(),'2001:db8:e11::11','2001:db8:e11::de',8181,9443,'/Common/edge91_outside','2001:db8:e12::c2','2001:db8:e12::c3',72],
 [gatewaysExamples(),'192.0.2.9','192.0.2.91',80,443,'/Common/gw91_outside','198.51.100.2','198.51.100.3'],
 [gatewaycustomExamples(),'198.18.42.9','198.18.42.190',8181,9443,'/Common/svc91_outside','198.18.43.241','198.18.43.242']
]){
 test('route coverage is per member and preserves the original network on rollback for '+destination,async()=>{
  for(const profile of ['asm,ltm','apm,ltm']){
   for(const {id,text:change,key,group} of rows){
    const expected={
     host:['GATEWAY','NO_EXPORTED_ROUTE'],override:['GATEWAY','GATEWAY'],
     'host-client':['GATEWAY','INGRESS_VLAN'],expanded:['GATEWAY','GATEWAY'],
     standard:['GATEWAY','GATEWAY'],specific:['GATEWAY','GATEWAY'],split:['GATEWAY','GATEWAY'],
     lower:['GATEWAY','NO_EXPORTED_ROUTE'],upper:['NO_EXPORTED_ROUTE','GATEWAY'],
     connected:['CONNECTED','CONNECTED'],mixed:['CONNECTED','GATEWAY'],
     'no-route':['NO_EXPORTED_ROUTE','NO_EXPORTED_ROUTE'],front:['INGRESS_VLAN','INGRESS_VLAN'],
     'specific-front':['GATEWAY','INGRESS_VLAN'],none:['GATEWAY','GATEWAY'],implicit:['GATEWAY','GATEWAY']
    }[key];
    if(!expected)continue;
    const flow=JSON.stringify({source,destination,protocol:'tcp',port:group==='http'?http:tls,vlan});
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,target:'17.5.1.6',base:modeledBaseline(profile),network:'',change,strict:true,flow}});
    const tx=ctx.tx;
    assert.ok(tx?.flow&&!tx.error&&!tx.applied,id);
    const a=tx.flow.after?.egress;
    assert.ok(a,id);
    for(const flag of ['native_verified','reachability_verified','traffic_verified'])assert.equal(a[flag],false,id);
    assert.equal(tx.flow.before?.egress,undefined);
    if(tx.rollback_gate.verified)assert.equal(tx.flow.rollback?.matches_modeled_path,true,id);
    assert.equal(tx.flow.rollback?.trace?.egress,undefined);
    const members=a.members.toSorted((x,y)=>x.member.localeCompare(y.member));
    assert.deepEqual(members.map(m=>m.status),expected,id);
    const unmodified=['none','implicit'].includes(key);
    assert.equal(a.snat,unmodified?'NONE':'AUTOMAP',id);
    assert.equal(a.status,!unmodified&&expected.every(s=>s==='CONNECTED'||s==='GATEWAY')?'CONFIGURED':'REVIEW',id);
    if(['standard','expanded','split','specific','override'].includes(key)){
     assert.deepEqual(members.map(m=>m.gateway),[primary,['standard','expanded'].includes(key)?primary:secondary],id);
     const first=key==='split'?width+1:width;
     const last=key==='override'?128:key==='specific'?width+1:first;
     assert.deepEqual(members.map(m=>m.prefix),[first,last],id);
    }
   }
  }
 });
}
