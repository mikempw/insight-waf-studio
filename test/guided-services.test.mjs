import test from 'node:test';
import assert from 'node:assert/strict';
import {guidedEdits,prepare} from '../public/change-wizard.mjs';

const service={name:'shop',front:'192.0.2.10',port:'443',protocol:'Client TLS',
 profile:'clientssl',backend:'192.0.2.20',backendPort:'8080'};

test('one service builds a dependency chain with existing TLS profile and inverse order',()=>{
 const edits=guidedEdits('service',service);
 const {changes,holds,rollbackOrder}=prepare(edits.toReversed());
 assert.deepEqual(holds,[]);
 assert.deepEqual(changes.map(x=>x.object),['/Common/shop-node','/Common/shop-pool','/Common/shop-vs']);
 assert.deepEqual(changes.map(x=>x.dependsOn.length),[0,1,1]);
 assert.deepEqual(rollbackOrder,changes.map(x=>x.key).reverse());
 assert.match(changes[1].command,/shop-node:8080/);
 assert.match(changes[2].command,/192\.0\.2\.10:443.*\/Common\/clientssl/);
 assert.ok(changes.every(x=>!x.adapter.apply));
 assert.ok(prepare(edits.slice(1)).holds.length);
 const tcp=prepare(guidedEdits('service',{...service,name:'/Tenant/web',protocol:'TCP'}));
 assert.doesNotMatch(tcp.changes[2].command,/clientside/);
 assert.match(tcp.changes[2].command,/destination \/Tenant\//);
});

test('network setup and existing-object updates use registered operations',()=>{
 const network=guidedEdits('network',{name:'web',address:'192.0.2.1/24',tag:'101'});
 const plan=prepare(network);
 assert.deepEqual(plan.holds,[]);
 assert.equal(plan.changes[1].command,'create net self /Common/web-self address 192.0.2.1/24 vlan /Common/web allow-service none');
 assert.ok(prepare(network,new Map([['net','none']])).holds.length);
 for(const [key,data,expected] of [
  ['route',{pool:'blue'},'virtual /Common/web pool /Common/blue'],
  ['monitor',{monitor:'/Custom/check'},'pool /Common/web monitor /Custom/check'],
  ['limit',{limit:'0'},'node /Common/web connection-limit 0']
 ]){
  const result=prepare(guidedEdits(key,{name:'web',...data}));
  assert.equal(result.changes[0].command,'modify ltm '+expected);
 }
});

test('invalid guided inputs cannot produce a partial plan',()=>{
 for(const diff of [{name:'bad; delete'},{name:''},{backend:service.front},{port:'0'},
  {front:'invalid'},{profile:''},{protocol:'invalid'},{backendPort:'65536'},{profile:'/Common/a\nb'}]){
  assert.throws(()=>guidedEdits('service',{...service,...diff}));
 }
 assert.throws(()=>guidedEdits('network',{name:'web',tag:'4095',address:'192.0.2.1/24'}));
 assert.throws(()=>guidedEdits('network',{name:'web',tag:'123',address:'192.0.2.0/24'}));
 assert.throws(()=>guidedEdits('custom',service));
});
