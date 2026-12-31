import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {operations} from '../public/system-operations.mjs';
import {singletons} from './rc46-platform.mjs';
import prior from './rc91-ve-prior-transactions.json' with {type:'json'};

const [ntp,dns,logging,schedule,telemetry]=operations;
const stanza=(op,body)=>op.kind+' { '+body+' }\n';
const original=new Map([
 [dns,'name-servers none'],
 [logging,'remote-servers none'],
 [ntp,'servers none'],
 [schedule,'status true'],
 [telemetry,'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0']
]);
const desired=new Map([
 [dns,'name-servers { 192.0.2.18 }'],
 [logging,'remote-servers { qa_studio { host 192.0.2.18 remote-port 514 } }'],
 [ntp,'servers { time.example.invalid }'],
 [schedule,'status false'],
 [telemetry,'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514']
]);

test('fixed platform controls match the prior discarded transactions, without assuming defaults',()=>{
 const controls=[...singletons.values()];
 const observed=[ntp,telemetry,schedule];
 for(const [i,op] of observed.entries()){
  const [,before,forward,inverse]=controls[i];
  assert.equal(before,original.get(op));
  assert.equal(op.compile(op),forward);
  assert.equal(op.inverse(op,stanza(op,before)),inverse);
 }
 assert.equal(prior.validationOnly,true);
 assert.equal(prior.rollbackVerified,false);
 assert.deepEqual(prior.reports.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const report of prior.reports){
  assert.deepEqual(report.accepted,['ntp','analytics','schedule'].flatMap(id=>['forward','inverse','combined'].map(phase=>id+'/'+phase)));
  assert.deepEqual([report.stanzas.ntp,report.stanzas.analytics,report.stanzas.schedule],['EMPTY','ABSENT','ABSENT']);
 }
 // DNS and logging entries in the survey are proposals, not receipts.
 const control=readFileSync(new URL('./extended106-trial.mjs',import.meta.url),'utf8');
 for(const op of operations){
  const undo=op.inverse(op,stanza(op,original.get(op)));
  assert.ok(control.includes("'"+op.compile(op)+"','"+undo+"'"));
 }
});

test('every singleton binds the task, single command, exact prior, exact mutation and inverse',()=>{
 for(const op of operations){
  const before=stanza(op,original.get(op)),after=stanza(op,desired.get(op));
  const command=op.compile(op),undo=op.inverse(op,before);
  assert.equal(op.singleton,true);
  assert.equal(op.object,op.kind);
  assert.deepEqual(op.parse(command),{object:op.kind,value:op.value});
  assert.deepEqual(operations.filter(x=>x.parse(command)),[op]);
  assert.equal(op.validUndo(op,undo),true);
  assert.equal(op.validUndo(op,undo,before),true);
  assert.equal(op.validUndo(op,undo,after),false);
  assert.equal(op.readback(op,after,before),true);
  assert.equal(op.readback(op,before,before),false);
  assert.equal(op.readback(op,after,after),false);
  assert.equal(op.readback(op,after),false);
  assert.equal(op.readback(op,after+after,before),false);
  assert.equal(op.readback(op,after.replace(' }',' extra none }'),before),false);
  assert.throws(()=>op.inverse(op,after));
  assert.throws(()=>op.inverse(op,before,[op]));
  assert.throws(()=>op.inverse({...op,command:command+' '},before));
  assert.equal(op.validUndo({...op,command:command+' '},undo),false);
  for(const bad of [undefined,'',stanza(op,''),before+before,before.trim().slice(0,-1),
    'other block {\n'+before+'}\n','sys dns { description "unterminated }\n'+before,
    before.replace(' { ',' { credential secret '),before.replace(' { ',' { '+original.get(op)+' ')]){
   assert.throws(()=>op.inverse(op,bad));
   assert.equal(op.validUndo(op,undo,bad),false);
   assert.equal(op.readback(op,after,bad),false);
  }
  for(const bad of [null,'',op.value+';',op.value+'\n',op.value+' } {',op.value+' extra',{}]){
   assert.throws(()=>op.compile({...op,value:bad}));
   assert.throws(()=>op.compile({...op,object:bad}));
  }
  for(const bad of [command+' ',command+'\n',command+';quit',' '+command,command+'\n'+command,command.replace('modify','delete')]){
   assert.equal(op.parse(bad),null);
  }
  for(const bad of [null,command,undo+' ',undo+'\n',undo+';quit',undo+'\n'+undo,undo.replace('modify','delete')]){
   assert.equal(op.validUndo(op,bad),false);
  }
 }
});

test('DNS replaces one explicit IPv4 and reconstructs only its exact previous value or none',()=>{
 const before=stanza(dns,'name-servers { 192.0.2.19 } search { example.invalid } number-of-dots 1');
 const empty=before.replace('{ 192.0.2.19 }','none');
 const after=before.replace('192.0.2.19','192.0.2.18');
 const undo=dns.inverse(dns,before);
 const clear=dns.inverse(dns,empty);
 assert.equal(dns.compile(dns),'modify sys dns name-servers replace-all-with { 192.0.2.18 }');
 assert.equal(undo,'modify sys dns name-servers replace-all-with { 192.0.2.19 }');
 assert.equal(clear,'modify sys dns name-servers none');
 assert.equal(dns.validUndo(dns,undo),true);
 assert.equal(dns.validUndo(dns,undo,before),true);
 assert.equal(dns.validUndo(dns,clear,empty),true);
 assert.equal(dns.validUndo(dns,undo,empty),false);
 assert.equal(dns.validUndo(dns,clear,before),false);
 assert.equal(dns.validUndo(dns,undo,undefined),false);
 assert.equal(dns.validUndo(dns,undo,before.replace('192.0.2.19','192.0.2.20')),false);
 assert.equal(dns.validUndo(dns,undo.replace('192.0.2.19','192.0.2.20'),before),false);
 assert.equal(dns.inverse(dns,before.replace('192.0.2.19','198.51.100.51')),
  'modify sys dns name-servers replace-all-with { 198.51.100.51 }');
 assert.equal(dns.readback(dns,after,empty),true);
 assert.equal(dns.readback(dns,after,before),true);
 for(const bad of [after.replace('192.0.2.18','192.0.2.19 192.0.2.18'),empty,
  after.replace('example.invalid','other.invalid'),after.replace('dots 1','dots 2')]){
  assert.equal(dns.readback(dns,bad,before),false);
 }
});

test('DNS refuses ambiguous prior settings and all add/delete, multi-server or injected inverses',()=>{
 const after=stanza(dns,desired.get(dns));
 for(const addresses of ['','none','192.0.2.18','192.0.2.19 192.0.2.20','192.0.2.16 192.0.2.16',
  '2001:db8::1','01.2.3.4','0.0.0.0','foo','127.0.0.1','224.0.0.1','192.0.2.19 } search { extra } search { other']){
  const before=stanza(dns,'name-servers { '+addresses+' }');
  assert.throws(()=>dns.inverse(dns,before));
  assert.equal(dns.validUndo(dns,'modify sys dns name-servers none',before),false);
  assert.equal(dns.readback(dns,after,before),false);
  assert.equal(dns.validUndo(dns,'modify sys dns name-servers replace-all-with { '+addresses+' }'),false);
 }
 for(const suffix of ['add { 192.0.2.18 }','delete { 192.0.2.18 }','none\n','none;quit',
  'replace-all-with { 192.0.2.19 } search none','replace-all-with { 192.0.2.19 }\nmodify sys dns name-servers none']){
  const command='modify sys dns name-servers '+suffix;
  assert.equal(dns.parse(command),null);
  assert.equal(dns.validUndo(dns,command),false);
 }
});

test('remote logging preserves existing typed destinations and refuses collisions or hidden settings',()=>{
 const old='archive { host 192.0.2.11 remote-port 5514 }';
 const before=stanza(logging,'remote-servers { '+old+' }');
 const after=before.replace(old,old+' qa_studio { host 192.0.2.18 remote-port 514 }');
 const undo=logging.inverse(logging,before);
 assert.equal(undo,'modify sys syslog remote-servers delete { qa_studio }');
 assert.equal(logging.validUndo(logging,undo.replace('qa_studio','archive')),false);
 assert.equal(logging.readback(logging,after,before),true);
 assert.equal(logging.readback(logging,after.replace(old,''),before),false);
 assert.equal(logging.readback(logging,after.replace('5514','514'),before),false);
 for(const bad of [before.replace('archive','QA_Studio'),before.replace('192.0.2.11 remote-port 5514','192.0.2.18 remote-port 514'),
  before.replace('5514','65536'),before.replace('5514','5514 passphrase hidden'),before.replace(old,old+' '+old)]){
  assert.throws(()=>logging.inverse(logging,bad));
 }
});

test('NTP and telemetry refuse existing active destinations, URL update toggles restore both ways',()=>{
 const time={...ntp,value:'clock.example.invalid'};
 const originalTime=stanza(ntp,'timezone UTC servers none');
 const changedTime=stanza(ntp,'servers { clock.example.invalid } timezone UTC');
 assert.equal(ntp.readback(time,changedTime,originalTime),true);
 assert.equal(ntp.readback(time,changedTime.replace('UTC','EST'),originalTime),false);
 assert.throws(()=>ntp.inverse(ntp,changedTime));
 const enabled={...schedule,value:'true'};
 assert.equal(schedule.inverse(enabled,stanza(schedule,'status false')),'modify sys url-db download-schedule urldb status false');
 assert.equal(schedule.readback(enabled,stanza(schedule,'status true'),stanza(schedule,'status false')),true);
 const before=stanza(telemetry,'offbox-tcp-port 0 offbox-protocol none offbox-tcp-addresses none');
 assert.equal(telemetry.readback(telemetry,stanza(telemetry,desired.get(telemetry)),before),true);
 for(const bad of [before.replace('port 0','port 514'),before.replace('offbox-protocol none',''),
  before.replace('addresses none','addresses { 192.0.2.55 }')]){
  assert.throws(()=>telemetry.inverse(telemetry,bad));
 }
 for(const op of [dns,logging,telemetry,ntp]){
  for(const value of ['127.0.0.1','224.0.0.1','169.254.0.1','192.0.2.256','192.0.02.1','0.0.0.0','https://example.invalid/']){
   assert.throws(()=>op.compile({...op,value}));
  }
 }
});
