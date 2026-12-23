import test from 'node:test';
import assert from 'node:assert/strict';
import {identity,identity6} from './rc32-live.mjs';
import {observePriority,recovered} from './rc32-recovery.mjs';
import evidence from './rc32-traffic.json' with {type:'json'};

test('both priority fixtures redirect all eight probes during the outage and restore the baseline',()=>{
 assert.equal(identity,'a12c4c4b9f7d4f9b3ae253e420e24482d5eb585b2da2b56911d4b4202fb3d343');
 assert.equal(identity6,'cbf1a34699ed0591b91c17473b5cb4cffb4c3252ee81cb63c0a470d9d2ec7260');
 for(const run of Object.values(evidence)){
   assert.equal(run.restored,true);
   assert.deepEqual(run.samples.slice(0,2),['AAAAAAAA','BBBBBBBB']);
 }
 assert.equal(evidence.ipv4.samples.at(-1),'AAAAAAAA');
 assert.equal(evidence.ipv6Initial.samples.at(-1),'AABAAAAB');
 assert.deepEqual(evidence.ipv6Timing.samples.slice(-4),Array(4).fill('AAAAAAAA'));
});
test('priority recovery requires consecutive healthy observations and exclusive primary traffic',()=>{
 const {probes,samples}=evidence.ipv6;
 assert.deepEqual(probes.map(p=>p.traffic),samples.slice(2));
 const line='Priority Groups        : 10/10/5 (highest/current/lowest)';
 const primary=observePriority(line,'AAAAAAAA');
 const backup=observePriority(line.replace('10/10','10/5'),'AAAAAAAA');
 assert.throws(()=>observePriority('available','AAAAAAAA'));
 assert.throws(()=>observePriority(line+'\n'+line,'AAAAAAAA'));
 assert.throws(()=>observePriority(line,'AAAAAAA'));
 assert.ok(!recovered([primary,backup]));
 assert.ok(!recovered([primary,observePriority(line,'AABAAAAB')]));
 for(let i=0;i<probes.length;i++)assert.ok(!recovered(probes.slice(0,i)));
 assert.ok(recovered(probes));
});
