// Standalone field-model tests. Only recorded, discarded evidence is read.
// No controller, DNS service, telemetry collector or appliance is contacted.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {settingsRow,settingsQualify,settingsUndo,settingsReadback} from '../lib/settings-model106.mjs';
import {operations} from '../public/system-operations.mjs';
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import prior from './rc91-ve-prior-transactions.json' with {type:'json'};
import {vectors} from './extended106-trial.mjs';

const levels='sys provision ltm {\n    level nominal\n}\nsys provision asm { level nominal }\nsys provision afm { level none }\n';
const listing=(kind,body,shape='NONEMPTY')=>levels+'# studio-recursive '+kind+' '+shape+'\n'+kind+' {\n    '+body+'\n}\n';
const asa='offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0';
const tcp='offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514';
const cases=[
 ['dns-first','DNS resolvers','name-servers none','name-servers { 192.0.2.18 }','EMPTY'],
 ['dns-pair','DNS resolvers','name-servers { 192.0.2.19 }','name-servers { 192.0.2.18 }','NONEMPTY'],
 ['schedule','Database settings','status true','status false','EMPTY'],
 ['telemetry','Telemetry export',asa,tcp,'EMPTY']
].map(([id,task,original,applied,shape])=>{
 const group=id.startsWith('dns')?'corrections':'initial';
 const [,forward,undo]=vectors(group).find(([name])=>name===id);
 const op=operations.find(s=>s.task===task);
 const row=settingsRow(forward);
 return {id,op,group,row,forward,undo,before:listing(op.kind,original,shape),after:listing(op.kind,applied)};
});

for(const c of cases)test(c.id+' offline round trip matches a paired validation-only control',()=>{
 const {id,op,group,row,forward,undo,before,after}=c;
 const record=group==='initial'?initial:corrections;
 assert.equal(op.compile(op),forward);
 assert.equal(row.command,forward);
 assert.equal(row.kind,op.kind);
 assert.equal(row.task,op.task);
 assert.equal(row.key,op.kind);
 assert.equal(row.create,false);
 assert.deepEqual(record.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const result of record.results){
  assert.equal(result.status,'DISCARDED');
  assert.equal(result.validationOnly,true);
  assert.equal(result.productionApproved,false);
  assert.deepEqual(result.checks.find(item=>item.id===id),{id,forward:'CLEAN',combined:'CLEAN'});
  const base=before.replace('asm',result.modules.split(',')[0]);
  const post=after.replace('asm',result.modules.split(',')[0]);
  assert.deepEqual(settingsQualify([row],base),[undo]);
  assert.equal(settingsUndo(row,undo),true);
  assert.equal(settingsUndo(row,undo,base),true);
  assert.equal(settingsUndo(row,undo,undefined),false);
  assert.equal(settingsReadback(row,post,undo),true);
  assert.equal(settingsReadback(row,post.replaceAll('\n','\r\n'),undo),true);
  assert.throws(()=>settingsReadback(row,base,undo));
  assert.throws(()=>settingsReadback(row,post.replace('NONEMPTY','EMPTY'),undo));
  assert.throws(()=>settingsQualify([row],post));
 }
});

test('DNS stores one replacement and refuses a syntactically valid inverse from any other prior state',()=>{
 const [empty,one]=cases;
 assert.equal(settingsUndo(one.row,one.undo,empty.before),false);
 assert.equal(settingsUndo(one.row,empty.undo,one.before),false);
 const old=one.before.replace('192.0.2.19','198.51.100.53');
 const proposed=one.forward.replace('192.0.2.18','203.0.113.5');
 const expected=one.undo.replace('192.0.2.19','198.51.100.53');
 const row=settingsRow(proposed);
 assert.deepEqual(settingsQualify([row],old),[expected]);
 assert.equal(settingsUndo(row,expected,old),true);
 assert.equal(settingsUndo(row,one.undo),true);
 assert.equal(settingsUndo(row,one.undo,old),false);
 assert.equal(settingsReadback(row,one.after.replace('192.0.2.18','203.0.113.5'),expected),true);
 assert.throws(()=>settingsReadback(row,one.after,expected));
 assert.throws(()=>settingsQualify([row],old.replace('NONEMPTY','EMPTY')));
 for(const token of ['192.0.2.19 198.51.100.53','2001:db8::3','127.0.0.1','192.0.2.999','198.051.100.53','none','203.0.113.5','']){
  const bad=old.replace('198.51.100.53',token);
  assert.throws(()=>settingsQualify([row],bad));
  assert.equal(settingsUndo(row,expected,bad),false);
  assert.equal(settingsUndo(row,expected.replace('198.51.100.53',token)),false);
 }
 for(const result of initial.results){
  const add=result.checks.find(item=>item.id==='nameserver');
  assert.equal(add.forward,'CLEAN');
  assert.equal(add.combined,'INCONCLUSIVE');
 }
 const [,add,remove]=vectors('initial').find(([id])=>id==='nameserver');
 assert.equal(settingsRow(add),null);
 assert.equal(settingsUndo(row,remove),false);
});

test('effective URL and analytics defaults do not replace missing recursive stanzas',()=>{
 for(const {stanzas,effective} of prior.reports){
  for(const field of ['analytics','schedule']){
   assert.equal(effective[field],'MATCH');
   assert.equal(stanzas[field],'ABSENT');
  }
 }
 for(const {row,before,undo} of cases.slice(2)){
  for(const raw of [before.replace('EMPTY','ABSENT'),before.replace(/^#.*\n/m,''),before.replace('EMPTY','empty')]){
   assert.throws(()=>settingsQualify([row],raw));
   assert.equal(settingsUndo(row,undo,raw),false);
  }
 }
 const [, ,schedule,stats]=cases;
 assert.equal(settingsRow(schedule.undo),null);
 assert.deepEqual(settingsQualify([stats.row],stats.before.replace(asa,
  'offbox-tcp-port 0\n    offbox-protocol none\n    offbox-tcp-addresses none')),[stats.undo]);
 assert.equal(settingsReadback(stats.row,stats.after.replace(tcp,
  'offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 offbox-protocol tcp'),stats.undo),true);
 for(const bad of ['offbox-protocol none','offbox-protocol none '+asa,asa.replace('port 0','port 514'),
  asa.replace('addresses none','addresses { 192.0.2.17 }'),asa.replace('protocol none','protocol tcp')]){
  assert.throws(()=>settingsQualify([stats.row],stats.before.replace(asa,bad)));
 }
 for(const bad of [tcp.replace('514','515'),tcp.replace('tcp ','udp '),tcp.replace('192.0.2.18','192.0.2.17'),
  tcp+' unexpected field',tcp.replace('192.0.2.18','192.0.2.18 192.0.2.19')]){
  assert.throws(()=>settingsReadback(stats.row,stats.after.replace(tcp,bad),stats.undo));
 }
});

test('malformed inventories, unsupported profiles, mixed operations and stale or forged rows remain closed',()=>{
 for(const {row,before,after,forward,undo} of cases){
  for(const bad of [null,'',before+before,before+'\0',before+'extra',before.replace('asm','gtm'),
   before.replace('level nominal','level minimum'),before.replace('afm { level none','afm { level nominal'),
   before.replace('afm','ltm'),before.replace('# studio-recursive','# studio-recursive wrong'),
   before+'sys ntp { servers none }\n',before.slice(0,-2),before.replace('\n}', '\n    secret hidden\n}')]){
   assert.throws(()=>settingsQualify([row],bad));
   assert.equal(settingsUndo(row,undo,bad),false);
  }
  for(const patch of [{key:'sys ntp'},{command:forward+' '},{module:'unknown'},{extension:false},{value:'other'},{create:true},{raw:'other'}]){
   const forged={...row,...patch};
   assert.throws(()=>settingsQualify([forged],before));
   assert.equal(settingsUndo(forged,undo),false);
   assert.throws(()=>settingsReadback(forged,after,undo));
  }
  for(const cmd of [null,'',undo+'\n',undo+' ',forward,undo+';quit',undo+'\n'+undo]){
   assert.equal(settingsUndo(row,cmd),false);
   assert.throws(()=>settingsReadback(row,after,cmd));
  }
  for(const input of [null,undefined,'',forward+'\n',forward+' extra',' '+forward,forward+'\n'+forward]){
   assert.equal(settingsRow(input),null);
  }
  for(const rows of [null,[],[row,row],[row,cases[2].row],[null]])
   assert.throws(()=>settingsQualify(rows,before));
 }
 for(const op of operations.filter(s=>s.task==='Logging'||s.task==='NTP'))assert.equal(settingsRow(op.compile(op)),null);
});
