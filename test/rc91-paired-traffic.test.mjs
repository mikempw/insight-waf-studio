import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {pairedTraffic} from '../scripts/rc91-paired-traffic.mjs';

test('Historical service response, interrupted sampling and paired recovery stay independent',async()=>{
 const {rows}=await pairedTraffic();
 assert.equal(rows.length,7);
 assert.equal(rows.reduce((n,r)=>n+r.requests,0),320);
 assert.equal(rows.reduce((n,r)=>n+r.successful,0),288);
 assert.deepEqual(rows.filter(r=>r.changed==='HTTP_503').map(r=>r.modules),['apm,ltm','apm,ltm']);
 assert.deepEqual(rows.filter(r=>r.changed==='NO_SAMPLE').map(r=>r.scenario),['disconnect']);
 const [canary,follower]=rows.filter(r=>r.group==='follower-fault');
 assert.equal(canary.changed,'HTTP_200');
 assert.equal(canary.result,'RECOVERED_FAILURE');
 assert.equal(follower.changed,'HTTP_503');
 assert.equal(follower.result,'RECOVERED_FAILURE');
 const raw=readFileSync('test/rc50-live.json','utf8');
 await assert.rejects(pairedTraffic(false,raw.replace('XXXXXXXXXXXXXXXX','BBBBBBBBBBBBBBBB')));
});
