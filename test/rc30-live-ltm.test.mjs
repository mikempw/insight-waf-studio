import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dualUndo} from './rc29-network.mjs';
import {fixture,pins} from './rc30-live-ltm.mjs';

test('isolated source persistence and FastHTTP alternatives restore every setup prefix',async()=>{
 assert.deepEqual(pins,{
   source:'53415d0ceaaba8c632eef9474007b520d7c014083e38267bcc2342f91413807c',
   fast:'831e0f55b5c99532426540929d922bcc31de5b710ac1491776877f9f32113309'
 });
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const key of Object.keys(pins)){
   const commands=fixture(key);
   const objects=new Set();
   for(const [i,command] of commands.entries()){
     objects.add(command.split(' ').slice(1,4).join(' '));
     const inverse=dualUndo.filter(c=>objects.has(c.slice(7)));
     assert.equal(inverse.length,i+1);
     await ctx.onmessage({data:{mode:7,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',
       network:'',target:'17.5.1.6',change:commands.slice(0,i+1).join('\n')}});
     assert.equal(ctx.result.rollback_gate.verified,true);
     assert.equal(ctx.result.generated_rollback.matches_baseline,true);
     assert.equal(ctx.result.generated_rollback.script,inverse.join('\n')+'\n');
     assert.equal(ctx.result.native_verified,false);
   }
 }
});

test('two isolated alternatives retain distinct traffic evidence and cleanup',()=>{
 const records=JSON.parse(readFileSync('test/rc30-ltm-traffic.json'));
 for(const [key,record] of Object.entries(records)){
   assert.equal(record.result,'INSPECTED');
   assert.equal(record.proposalVerified,false);
   assert.equal(record.restored,true);
   assert.equal(record.mode,key==='fast'?'fast':'source');
   const [sample]=record.samples;
   assert.ok(sample.success);
   assert.equal(sample.requests,key==='source'?48:24);
   assert.equal(sample.sources.length,sample.requests/12);
   for(const [a,b] of sample.sources){
     assert.equal(a+b,12);
     if(record.mode==='source')assert.ok(a===0||b===0);
   }
   if(key==='source')assert.equal(sample.records,sample.sources.length);
   if(key!=='sourceInitial')for(const i of [0,1])assert.ok(sample.sources.some(pair=>pair[i]>0));
 }
});
