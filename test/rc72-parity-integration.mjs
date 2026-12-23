import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {modelServices,services} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';

const base='sys global-settings { hostname lab.example.invalid }\n';
const target='17.5.1.6';

// Independent declarations. Do not derive these from the transaction or its inverse.
function listing(id,priority){
 const v6=id.startsWith('v6'),tls=id.endsWith('tls');
 const client=v6?'2001:db8:77::':'198.18.77.',server=v6?'2001:db8:78::':'198.18.78.';
 const mask=v6?64:29;
 return base+`net vlan /Common/qa_client { interfaces { 1.1 { untagged } } }
net vlan /Common/qa_server { interfaces { 1.2 { untagged } } }
net self /Common/qa_front { address ${client}1/${mask} vlan /Common/qa_client allow-service none }
net self /Common/qa_back { address ${server}1/${mask} vlan /Common/qa_server allow-service none }
ltm node /Common/qa_backend_a { address ${server}4 }
ltm node /Common/qa_backend_b { address ${server}5 }
ltm pool /Common/qa_origin {
 min-active-members 1
 members { /Common/qa_backend_a:8443 { priority-group 10 } /Common/qa_backend_b:8443 { priority-group ${priority} } }
 monitor /Common/http
}
ltm virtual /Common/qa_vip {
 destination /Common/${client}3${v6?'.':':'}${tls?443:80}
 source ${client}${v6?'':'0'}/${mask}
 ip-protocol tcp
 pool /Common/qa_origin
 profiles { /Common/tcp { context all } /Common/http { context all } ${tls?'/Common/clientssl { context clientside }':''} }
 ${tls?'persist { /Common/cookie { default yes } }':''}
 source-address-translation { type automap }
 vlans { /Common/qa_client }
 vlans-enabled
}
`;
}
function review(request,exit=2){
 const result=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{
  input:JSON.stringify({base,...request}),encoding:'utf8',timeout:15000
 });
 const data=JSON.parse(result.stdout);
 assert.equal(result.status,exit,JSON.stringify(data).slice(0,1000));
 assert.equal(data.native_verified,false);
 return data;
}
function pack(commands){
 const result=review({operation:'package',mode:'transaction',strict:true,target,change:commands.join('\n')});
 assert.equal(result.status,'REVIEW');
 return {package:result.package,pin:result.pin};
}
for(const id of ['v4-http','v4-tls','v6-http','v6-tls']){
 test(id+' strict postchange parity across setup, edit and independent inverse',()=>{
  const rows=[...services(),...inverses()].filter(r=>r.id===id&&!r.stage.endsWith('-cleanup'));
  assert.deepEqual(rows.map(r=>r.stage),['setup','edit','inverse','post','restore']);
  const states={};
  for(const {stage,commands} of rows){
   const prepared=pack(commands);
   states[stage]=prepared.package.expected_model;
   const current=listing(id,['edit','post'].includes(stage)?15:5);
   const observed=review({operation:'postchange',current,...prepared});
   assert.equal(observed.status,'REVIEW');
   assert.equal(observed.matches_expected,true);
   assert.equal(observed.drift_count,0);
   assert.equal(observed.rollback_verified,true);
  }
  assert.notEqual(states.setup,states.edit);
  assert.equal(states.edit,states.post);
  assert.equal(states.inverse,states.setup);
  assert.equal(states.restore,states.setup);
  // A syntactically valid inverse can still restore the wrong priority.
  // The generated teardown of that entire service also passes, so require
  // comparison to the original running declaration before any cleanup.
  for(const {commands} of rows.filter(r=>['inverse','restore'].includes(r.stage))){
   const wrong=commands.slice();
   assert.match(wrong.at(-1),/priority-group 5 /);
   wrong[wrong.length-1]=wrong.at(-1).replace('priority-group 5 ','priority-group 6 ');
   const prepared=pack(wrong);
   assert.notEqual(prepared.package.expected_model,states.setup);
   const drift=review({operation:'postchange',current:listing(id,5),...prepared},1);
   assert.equal(drift.status,'FAIL');
   assert.equal(drift.decision,'BLOCK');
   assert.equal(drift.matches_expected,false);
   assert.equal(drift.rollback_verified,false);
   assert.deepEqual(drift.conflicts,['ltm pool /Common/qa_origin']);
   assert.equal(drift.drift_count,1);
  }
  const cleanup=[...services(),...inverses()].filter(r=>r.id===id&&r.stage.endsWith('-cleanup'));
  assert.equal(cleanup.length,5);
  modelServices(base,cleanup);
 });
}
