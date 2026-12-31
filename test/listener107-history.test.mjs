import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {listenerLifecycleFixture} from './listener107-lifecycle.mjs';
import {matchesListenerReceipts} from './listener107-receipt.mjs';

test('the original DNS service receipt covers the second copy only',()=>{
 const raw=readFileSync(new URL('../evidence/listener-107-slot2.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'1bfad0dc11a53f56b3c660a67402864872b39c5cb7f6d0a4e596b23089cf52db');
 const record=JSON.parse(raw);
 assert.equal(record.trials.length,1);
 const [b]=record.trials;
 assert.equal(b.slot,2);
 assert.equal(b.guards.length,14);
 assert.equal(b.result.scope,listenerLifecycleFixture());
 assert.deepEqual(b.result.samples,['SILENT','A'.repeat(16),'SILENT']);
 for(const key of ['rollbackVerified','trafficVerified','gtmSavedRestored','cleanup'])assert.equal(b.result[key],true);
 assert.equal(b.result.deploymentEnabled,false);
 assert.equal(matchesListenerReceipts(record),false);
 assert.equal(matchesListenerReceipts({...record,trials:[b,b]}),false);
});

test('both staged services require the exact original answers and full recovery on each distinct copy',()=>{
 const pair=JSON.parse(readFileSync(new URL('../evidence/listener-107-live.json',import.meta.url)));
 const initial=JSON.parse(readFileSync(new URL('../evidence/listener-107-slot2.json',import.meta.url)));
 assert.deepEqual(pair.trials[0],initial.trials[0]);
 assert.ok(matchesListenerReceipts(pair));
 assert.deepEqual(pair.trials[0].result,pair.trials[1].result);
});
