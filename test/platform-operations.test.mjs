// Synthetic readbacks. The RC.46 records cover the related merge examples,
// not these TMSH creates, generated credentials, TLS or actual link health.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {operations} from '../public/platform-operations.mjs';
import {examples} from '../public/operation-examples-a.mjs';
import {exerciseOperation} from '../public/operation-exercise.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import observations from './rc46-recovery.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import {vectors} from './extended106-trial.mjs';

const [chain,tenant,service,router,traffic,device]=operations;
const application=examples.find(e=>e.module==='app'&&e.task==='Application service');
const level='sys provision ltm { level nominal }\n';
const profile='ltm profile client-ssl Common/clientssl { defaults-from none cert Common/default.crt key Common/default.key }\n';
const bundle='sys file ssl-cert Common/ca-bundle.crt { }\n';
const common='auth partition Common { default-route-domain 0 }\n';
const center='gtm datacenter Common/qa_dc { description qa }\n';
const lc='sys provision lc { level nominal }\n';
const nested=`ltm profile client-ssl Common/studio_chain {
    cert-key-chain {
        default {
            cert Common/default.crt
            chain Common/ca-bundle.crt
            key Common/default.key
        }
    }
    defaults-from Common/clientssl
    inherit-certkeychain false
}
`;
const cases=[
 [chain,level+profile+bundle,nested,
  'create ltm profile client-ssl /Common/studio_chain defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt'],
 [tenant,level+common,'auth partition qa_studio { default-route-domain 0 }\n','create auth partition qa_studio'],
 [service,application.before,application.after.slice(application.before.length),'create sys application service /Common/qa_app template none'],
 [router,lc+center,'gtm link Common/qa_link { datacenter Common/qa_dc router-addresses { 192.0.2.36 } }\n',
  'create gtm link /Common/qa_link datacenter /Common/qa_dc router-addresses add { 192.0.2.36 }'],
 [traffic,level,'cm traffic-group Common/qa_group { description qa }\n',
  'create cm traffic-group /Common/qa_group description qa'],
 [device,level,'cm device-group Common/qa_group { type sync-only }\n',
  'create cm device-group /Common/qa_group type sync-only']
];

test('paired discard checks cover the explicit chain and the two detached group candidates',()=>{
 const rows=vectors('corrections');
 assert.equal(createHash('sha256').update(JSON.stringify(rows)).digest('hex'),corrections.scope);
 assert.deepEqual(corrections.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const [id,op] of [['chain-explicit',chain],['traffic-group',traffic],['device-group',device]]){
  const [,base]=cases.find(([spec])=>spec===op);
  assert.deepEqual(rows.find(([name])=>name===id),[id,op.compile(op),op.inverse(op,base)]);
  for(const result of corrections.results){
   assert.equal(result.status,'DISCARDED');
   assert.equal(result.validationOnly,true);
   assert.equal(result.productionApproved,false);
   assert.deepEqual(result.checks.find(r=>r.id===id),{id,forward:'CLEAN',combined:'CLEAN'});
   assert.equal(result.checks.find(r=>r.id==='app').combined,'REJECTED 01020036:3');
  }
 }
});

test('detached candidates never authorize group members, traffic assignment, synchronization or failover',()=>{
 for(const op of [traffic,device]){
  assert.equal(op.candidateOnly,true);
  assert.equal(op.deploymentEnabled,false);
  const [,base,body,cmd]=cases.find(([spec])=>spec===op);
  for(const object of ['/Common/traffic-group-local-only','/Common/traffic-group-1','/Common/device_trust_group']){
   assert.throws(()=>op.compile({...op,object}));
  }
  for(const extra of ['devices add { /Common/peer }','auto-sync enabled','type sync-failover',
   'ha-order { /Common/peer }','network-failover enabled','traffic-group /Common/other']){
   assert.equal(op.parse(cmd+' '+extra),null);
   assert.throws(()=>op.inverse({...op,command:cmd+' '+extra},base));
   assert.equal(op.readback(op,base+body.replace(' }',' '+extra+' }')),false);
  }
 }
 assert.throws(()=>device.compile({...device,value:'sync-failover'}));
 for(const cmd of ['run cm config-sync to-group /Common/qa_group','run sys failover standby']){
  assert.ok(operations.every(op=>op.parse(cmd)===null));
 }
});

test('prior partition, application service and link exercises retain their original scope',()=>{
 for(const op of [tenant,service,router]){
  const record=mergeExamples.find(r=>r.tasks.includes(op.module+'/'+op.task));
  assert.ok(record);
  assert.equal(createHash('sha256').update(record.text).digest('hex'),record.sha256);
  const id='17.5.1.6/0.0.25/'+(op===router?'asm,lc,ltm':'asm,ltm')+'/'+record.sha256;
  assert.deepEqual(observations.find(([key])=>id===key),[id,'live',op===router?2:1]);
 }
});

test('only canonical single commands with typed names, fixed values and safe inverses round-trip',()=>{
 for(const [op,base,body,command] of cases){
  const row={object:op.object,value:op.value,...(op.address?{address:op.address}:{})};
  assert.equal(op.compile(row),command);
  assert.deepEqual(op.parse(command),row);
  assert.equal(op.compile(op.parse(command)),command);
  const inverse=op===service?'delete sys application service /Common/qa_app.app/qa_app':'delete '+op.kind+' '+op.object;
  assert.equal(op.inverse({...row,undo:'other'},base),inverse);
  assert.throws(()=>op.inverse({...row,command:command+' extra'},base));
  assert.throws(()=>op.inverse(row,base,[op]));
  assert.throws(()=>op.compile({...row,module:'other'}));
  for(const bad of ['/Common/../other','all','/Common/all','/Common/abc;','/Common/a b','../nested',
   'x'.repeat(64),0,undefined,null,{}])assert.throws(()=>op.compile({...row,object:bad}));
  for(const bad of ['bad;','a b','/Other/foo','unexpected',[],null,42])assert.throws(()=>op.compile({...row,value:bad}));
  for(const bad of [null,command+'\n',command+' extra',command+'; save sys config',
   command.replace(' ','  '),command.replace('create','modify')])assert.equal(op.parse(bad),null);
  assert.throws(()=>op.inverse(row,base+body));
  assert.throws(()=>op.inverse(row,base+body.replace(op.object.split('/').at(-1),op.object.split('/').at(-1).toUpperCase())));
  assert.equal(op.readback(row,base+body),true);
  assert.equal(op.readback(row,(base+body).replaceAll('Common/','/Common/').replaceAll('\n','\r\n')),op!==service);
  for(const changed of [base,base+body+body,base+body.slice(0,-2),base+'other group x { '+body+' }\n',
   base+body.replace(/}\n$/,' unknown true }\n')])assert.equal(op.readback(row,changed),false);
  for(const bad of [base.replace('level nominal','level none'),base.slice(base.indexOf('\n')+1),base+base]){
   assert.throws(()=>op.inverse(row,bad));
   assert.equal(op.readback(row,bad+body),false);
  }
 }
});

test('the application example previews the separate nested removal while preserving the rejected combined control',()=>{
 const {before,after}=application;
 const row={module:service.module,task:service.task,object:service.object,value:service.value};
 assert.equal(service.candidateOnly,true);
 assert.equal(service.deploymentEnabled,false);
 assert.deepEqual(service.requires,['apm','asm','ltm']);
 assert.deepEqual(service.inventory,['sys application service','sys folder']);
 assert.deepEqual(vectors('corrections').find(([id])=>id==='app'),
  ['app',service.compile(row),'delete sys application service /Common/qa_app']);
 assert.equal(service.readback(row,after,before),true);
 assert.equal(service.readback(row,after.replaceAll('\n','\r\n'),before),true);
 assert.equal(service.readback({...row,object:'/Common/Shop_1'},after.replaceAll('qa_app','Shop_1'),before),false);
 const sibling='ltm pool Common/other { }\n';
 assert.equal(service.readback(row,after.replace('sys folder ',sibling+'sys folder '),before+sibling),true);
 assert.equal(service.readback(row,after+sibling,before),false);
 assert.equal(service.readback(row,after,after),false);
 const inverse='delete sys application service /Common/qa_app.app/qa_app';
 for(const state of [before,before+sibling,before+'sys provision gtm { level none }\n'])
  assert.equal(service.inverse(row,state),inverse);
 assert.throws(()=>service.inverse(row,after));
 const report=exerciseOperation(row,before,after);
 assert.deepEqual([report.status,report.matched,report.inverse],['MATCH',true,[inverse]]);
 assert.deepEqual(report.findings,[]);
 assert.deepEqual(report.commands,['create sys application service /Common/qa_app template none']);
 assert.equal(report.productionApproved,false);
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.deploymentEnabled,false);
});

test('application removal is unavailable for other profiles, earlier changes and any prior mention of the fixture',()=>{
 const {before,after}=application;
 const pair=after.slice(before.length);
 for(const prior of [[router],[service],null,'',{}])assert.throws(()=>service.inverse(service,before,prior));
 for(const object of ['/Common/Shop_1','/Common/QA_APP','/Common/qa_app2']){
  const row={...service,object};
  assert.equal(service.compile(row),'create sys application service '+object+' template none');
  assert.throws(()=>service.inverse(row,before));
  assert.deepEqual(exerciseOperation(row,before,after.replaceAll('qa_app',object.slice(8))).inverse,[]);
 }
 for(const raw of [
  ...service.requires.flatMap(id=>['','sys provision '+id+' { level none }\n','sys provision '+id+' { level minimum }\n']
   .map(value=>before.replace('sys provision '+id+' { level nominal }\n',value))),
  ...['nominal','minimum','dedicated','none extra'].map(level=>before+'sys provision gtm { level '+level+' }\n'),
  before+'sys provision ASM { level none }\n',before+'sys provision asm { level nominal }\n',
  before+'sys folder Common/QA_APP.app { }\n',before+'sys application service Common/qa_app { }\n',
  before+'ltm pool Common/other { description prefix_QA_APP_suffix }\n',
  before+'ltm pool Common/other { app-service /Common/qa_app.app/qa_app }\n'
 ]){
  assert.throws(()=>service.inverse(service,raw));
  assert.equal(service.readback(service,raw+pair,raw),false);
  const report=exerciseOperation(service,raw,raw+pair);
  assert.deepEqual([report.status,report.inverse],['HOLD',[]]);
 }
});

test('the nested service and its owner reject wrong paths, added fields, collisions and external references',()=>{
 const {before,after}=application;
 const start=after.indexOf('sys folder '),serviceOnly=after.slice(0,start),folder=after.slice(start);
 const flat='sys application service Common/qa_app { template none }\n';
 const object='Common/qa_app.app/qa_app';
 const extra='ltm virtual Common/shop { app-service /Common/qa_app.app/qa_app }\n';
 for(const changed of [before+flat,serviceOnly,before+folder,serviceOnly+serviceOnly.slice(before.length)+folder,
  after+folder,before+folder+serviceOnly.slice(before.length),after+flat,after+flat.replace('qa_app','QA_APP'),
  after+extra,after+extra.replace('qa_app.app/qa_app','QA_APP.app/other'),
  after+'sys folder Common/qa_app.app/nested { }\n',after+'sys folder Common/QA_APP.APP { }\n',
  after.replace('strict-updates disabled','strict-updates enabled'),after.replace('    lists none\n',''),
  after.replace('metadata none','metadata none\n    template none'),after.replace('variables none','variables { }'),
  after.replace('inherited-devicegroup true','inherited-devicegroup false'),after.replace('device-group none','device-group group'),
  after.replace('Common/traffic-group-1','traffic-group-1'),serviceOnly+folder.replace('traffic-group-1','traffic-group-2'),
  serviceOnly+folder.replace('app-service /Common/','app-service Common/'),
  serviceOnly+folder.replace(object,'Common/other.app/other'),serviceOnly+folder.replace('inherited-traffic-group true','inherited-traffic-group false'),
  after.replace(object,'Common/qa_app'),after.replace('sys folder Common/','sys folder /Common/'),
  before+'sys folder Common/other {\n'+after.slice(before.length)+'}\n']){
   assert.equal(service.readback(service,changed),false,changed);
 }
 assert.equal(service.readback(service,after+extra,before+extra),false);
});

test('client SSL requires the built-in chain and an explicit matching key pair',()=>{
 const [,base,body,command]=cases[0];
 assert.equal(chain.parse(command.replace('cert /Common/default.crt key /Common/default.key ','')),null);
 for(const object of ['/Common/clientssl','/Common/clientssl-insecure-compatible'])assert.throws(()=>chain.compile({...chain,object}));
 for(const dependency of [profile,bundle])assert.throws(()=>chain.inverse(chain,base.replace(dependency,'')));
 const direct='ltm profile client-ssl Common/studio_chain { defaults-from Common/clientssl cert Common/default.crt key Common/default.key chain Common/ca-bundle.crt }\n';
 assert.equal(chain.readback(chain,base+direct),true);
 for(const wrong of [body.replace('Common/default.key','Common/unknown.key'),body.replace('Common/ca-bundle.crt','none'),
  body.replace('default {','default { key Common/default.key'),body.replace('false','true'),body.replace('default {','a {'),
  direct.replace('cert Common/default.crt key Common/default.key ',''),direct.replace('key Common/default.key','passphrase none')]){
  assert.equal(chain.readback(chain,base+wrong),false);
 }
});

test('empty partitions and template-free services reject existing names, roles and templates',()=>{
 for(const object of ['common','Common','root','GLOBAL/tenant','/Common/qa_studio','regex','shared','recursive']){
  assert.throws(()=>tenant.compile({...tenant,object}));
 }
 assert.throws(()=>tenant.inverse(tenant,level));
 assert.equal(tenant.readback(tenant,level+common+'auth partition qa_studio { default-route-domain 1 }\n'),false);
 assert.equal(tenant.readback(tenant,level+common+'auth partition qa_studio { role admin }\n'),false);
 assert.throws(()=>service.inverse(service,level+'sys application service Common/qa_app.app/qa_app { template none }\n'));
 assert.equal(service.readback(service,level+'sys application service Common/qa_app { template Common/app }\n'),false);
});

test('link requires a visible data center, an unused router and exactly one router on readback',()=>{
 const [,base,body]=cases[3];
 assert.throws(()=>router.inverse(router,lc));
 for(const address of ['0.0.0.0','127.0.0.1','192.0.2.01','224.0.0.1','192.0.2.1 }','192.0.2.1/24'])assert.throws(()=>router.compile({...router,address}));
 const other=body.replace('qa_link','other');
 assert.throws(()=>router.inverse(router,base+other));
 assert.throws(()=>router.inverse(router,base,[{...router,object:'/Common/other'}]));
 assert.equal(router.readback(router,base+body+other),false);
 for(const wrong of [body.replace('qa_dc','other'),body.replace('192.0.2.36','192.0.2.36 192.0.2.37')]){
  assert.equal(router.readback(router,base+wrong),false);
 }
});
