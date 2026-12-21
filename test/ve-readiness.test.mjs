import test from 'node:test';
import assert from 'node:assert/strict';
import {readinessReport} from './ve-readiness.mjs';

const observed='config-space 1\nlinks 4 0\nnet vlan 0\nnet self 0\nltm virtual 0\nltm pool 0\nltm node 0\ncm device 1\ncm device-group 0\nUNCHANGED\n';
test('standalone inspection reports missing links, service and peer',()=>{
 const r=readinessReport(observed);
 assert.deepEqual(r.holds,['NO_ACTIVE_LINK','NO_DATA_NETWORK','INCOMPLETE_LTM_SERVICE','NO_FAILOVER_PAIR']);
 assert.equal(r.outcome,'BLOCKED');
 assert.equal(r.runtimeVerified,false);
 assert.equal(r.proposalVerified,false);
});
test('synthetic populated counts cannot establish runtime success',()=>{
 const synthetic=observed.replaceAll(' 0\n',' 1\n').replace('cm device 1','cm device 2');
 const r=readinessReport(synthetic);
 assert.deepEqual(r.holds,[]);
 assert.equal(r.outcome,'REQUIRES_TRAFFIC_TEST');
 assert.equal(r.runtimeVerified,false);
 assert.equal(r.proposalVerified,false);
});
test('incomplete, inconsistent and extra data fail closed',()=>{
 for(const data of [observed.replace('UNCHANGED','CHANGED'),observed.replace('links 4 0','links 4 5'),
   observed.replace('cm device 1','cm device 0'),observed.replace('net vlan 0\n',''),observed+'extra\n',
   observed.replace('links 4 0','links 999999999999999999 0')]){
   assert.throws(()=>readinessReport(data));
 }
});

test('an exhausted config filesystem blocks an otherwise populated lab',()=>{
 const full=observed.replaceAll(' 0\n',' 1\n').replace('cm device 1','cm device 2').replace('config-space 1','config-space 0');
 const report=readinessReport(full);
 assert.equal(report.outcome,'BLOCKED');
 assert.deepEqual(report.holds,['CONFIG_FILESYSTEM_FULL']);
 assert.throws(()=>readinessReport(full.replace('config-space 0\n','')));
 assert.throws(()=>readinessReport(full.replace('config-space 0','config-space unknown')));
});
