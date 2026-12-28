// Synthetic inventory only. The live controller must bind the complete
// device baseline and post-image, separately validate the transactions and
// verify restoration and service health before accepting a retained change.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {extendedRow,extendedUndo,extendedQualify,extendedReadback} from '../lib/extended-model.mjs';

const provision='sys provision ltm { level nominal }\nsys provision asm { level nominal }\n';
const certificates=[
 'ltm profile client-ssl Common/clientssl',
 'sys file ssl-cert Common/ca-bundle.crt',
 'sys file ssl-cert Common/default.crt',
 'sys file ssl-key Common/default.key'
];
const stock=certificates.map(name=>name+' { }\n').join('');
const pair='cert Common/default.crt key Common/default.key chain Common/ca-bundle.crt';
const defaults='defaults-from Common/clientssl';
const cases=[
 ['DNS profile','create ltm profile dns /Common/studio_dns defaults-from /Common/dns',
  'delete ltm profile dns /Common/studio_dns',
  'ltm profile dns Common/dns {\n    defaults-from none\n}\n',
  'ltm profile dns Common/studio_dns { defaults-from Common/dns }\n'],
 ['NTP','modify sys ntp servers replace-all-with { 198.18.78.4 }',
  'modify sys ntp servers none',
  'sys ntp { servers none }\n','sys ntp { servers { 198.18.78.4 } }\n'],
 ['Logging','modify sys syslog remote-servers add { qa_studio { host 198.18.78.5 remote-port 514 } }',
  'modify sys syslog remote-servers delete { qa_studio }',
  'sys syslog { remote-servers none }\n',
  'sys syslog {\n    remote-servers {\n        qa_studio {\n            host 198.18.78.5\n            remote-port 514\n        }\n    }\n}\n'],
 ['Chain reference','create ltm profile client-ssl /Common/studio_chain defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt',
  'delete ltm profile client-ssl /Common/studio_chain',stock,
  'ltm profile client-ssl Common/studio_chain { '+defaults+' '+pair+' }\n'],
 ['Category','create sys url-db url-category /Common/qa_category display-name qa',
  'delete sys url-db url-category /Common/qa_category',
  'sys url-db url-category Common/existing { }\n',
  'sys url-db url-category Common/qa_category { display-name qa }\n']
].map(([task,command,undo,initial,after])=>{
 const row=extendedRow(command);
 return {task,command,undo,initial,after,row,base:provision+initial,post:provision+(row?.create?initial:'')+after};
});

for(const c of cases)test(c.task+' binds exactly one typed proposal, prior, post-image and inverse',()=>{
 const {task,command,undo,initial,row,base,post}=c;
 assert.ok(row?.extension);
 assert.equal(row.command,command);
 assert.equal(row.task,task);
 assert.equal(row.create,command.startsWith('create '));
 assert.equal(row.key,row.create?undo.slice(7):row.object);
 for(const modules of ['asm','apm']){
  const profile=t=>t.replace('provision asm','provision '+modules);
  assert.deepEqual(extendedQualify([row],profile(base)),[undo]);
  assert.equal(extendedReadback(row,profile(post),undo),true);
 }
 assert.deepEqual(extendedQualify([row],base.replaceAll('\n','\r\n')),[undo]);
 assert.equal(extendedReadback(row,post.replaceAll(' Common/',' /Common/'),undo),true);
 assert.equal(extendedUndo(row,undo),true);
 assert.throws(()=>extendedQualify([row],post));
 assert.throws(()=>extendedQualify([row],initial));
 assert.throws(()=>extendedQualify([row],base+initial));
 assert.throws(()=>extendedReadback(row,base,undo));
 assert.throws(()=>extendedReadback(row,post+c.after,undo));
 for(const wrong of [null,undefined,'',undo+'\n',undo+';quit',undo+' ',command,undo.replace(' ','  '),
  ...cases.filter(other=>other!==c).map(other=>other.undo)]){
  assert.equal(extendedUndo(row,wrong),false);
  assert.throws(()=>extendedReadback(row,post,wrong));
 }
 for(const changed of [{key:'sys ntp altered'},{extension:false},{create:!row.create},{module:'arbitrary'},
  {object:'other'},{command:command+' '},{value:'replaced'},{profile:'/Common/unsafe'}]){
  const forged={...row,...changed};
  assert.equal(extendedUndo(forged,undo),false);
  assert.throws(()=>extendedQualify([forged],base));
  assert.throws(()=>extendedReadback(forged,post,undo));
 }
});

test('no cross-family or multi-command transaction, empty marker, hidden declaration or unsupported operation',()=>{
 const [a,b]=cases;
 for(const rows of [[],[a.row,a.row],[a.row,b.row],null,[{}],[null]]){
  assert.throws(()=>extendedQualify(rows,a.base));
 }
 for(const input of [null,{},a.command+'\n'+b.command,a.undo,' '+a.command,a.command+' ',a.command+';quit',
  'create ltm profile dns /Tenant/studio_dns defaults-from /Common/dns',
  'modify sys dns name-servers replace-all-with { 192.0.2.18 }',
  'create sys url-db url-category /Common/example display-name x urls add { example }',
  'create ltm profile client-ssl /Common/studio_chain defaults-from /Common/clientssl chain /Common/ca-bundle.crt',
  'create security dos profile /Common/qa_dos description qa']){
  assert.equal(extendedRow(input),null);
 }
 for(const {row,base} of cases){
  for(const malformed of [undefined,'',provision,base.replace('level nominal','level none'),base+'}',
   base.slice(0,-2),base+'trailing',base+'sys provision ltm { level nominal }\n',base+'sys provision ltm { level none }\n',
   base+'ltm rule Common/x { }\n',base+'sys file ssl-key Common/other.key { }\n',base+'\0']){
   assert.throws(()=>extendedQualify([row],malformed));
  }
 }
});

test('name-only inventories reject existing targets, case aliases and hidden parent references',()=>{
 for(const {row,base} of cases.filter(c=>c.row.create)){
  for(const name of [row.object,row.object.slice(1),row.object.toUpperCase().replace('COMMON','Common')]){
   assert.throws(()=>extendedQualify([row],base+row.kind+' '+name+' { }\n'));
  }
 }
 const {row,base,post,undo}=cases[0];
 assert.throws(()=>extendedQualify([row],base.replace('Common/dns','Common/other')));
 assert.throws(()=>extendedReadback(row,post.replace('defaults-from Common/dns','defaults-from Common/other'),undo));
 const category=cases[4];
 assert.throws(()=>extendedQualify([category.row],category.base.replace('asm','gtm')));
 assert.throws(()=>extendedReadback(category.row,category.post.replace('display-name qa','display-name other'),category.undo));
 assert.throws(()=>extendedReadback(category.row,category.post.replace('display-name qa','display-name qa urls { }'),category.undo));
});

test('SSL needs stock files by name only and all three explicit references on the new profile',()=>{
 const {row,base,post,undo}=cases[3];
 for(const name of certificates){
  assert.throws(()=>extendedQualify([row],base.replace(name+' { }\n','')));
  assert.throws(()=>extendedQualify([row],base.replace(name+' { }',name+' { contents hidden }')));
  assert.throws(()=>extendedReadback(row,post.replace(name+' { }\n',''),undo));
 }
 const chained=post.replace(pair,'cert-key-chain { default { '+pair+' } }');
 assert.equal(extendedReadback(row,chained,undo),true);
 for(const wrong of [post.replace(pair,'chain Common/ca-bundle.crt'),post.replace(pair,pair+' passphrase hidden'),
  post.replace(pair,pair.replace('default.key','other.key')),post.replace(pair,pair.replace('default.crt','other.crt')),
  post.replace(pair,pair.replace('ca-bundle.crt','other.crt')),chained.replace('default {','other {'),
  chained.replace('default {','default { passphrase hidden '),chained.replace(pair,pair+' key Common/default.key')]){
  assert.throws(()=>extendedReadback(row,wrong,undo));
 }
});

test('NTP and logging require explicit empty originals and the complete clean post-image',()=>{
 const [,time,log]=cases;
 for(const {row,initial,base,post,undo} of [time,log]){
  for(const prior of [initial.replace('none','{ }'),initial.replace('none','{ 192.0.2.11 }'),
   initial.replace('none','none extra enabled'),initial.replace('none','none timezone UTC')]){
   assert.throws(()=>extendedQualify([row],provision+prior));
  }
  assert.throws(()=>extendedQualify([row],base.replace('none','none description unsafe')));
  assert.throws(()=>extendedReadback(row,post.replace('198.18.78.','198.18.77.'),undo));
 }
 assert.throws(()=>extendedReadback(time.row,time.post.replace('198.18.78.4','198.18.78.4 192.0.2.1'),time.undo));
 const implicit=log.post.replace('            remote-port 514\n','');
 assert.notEqual(log.post,implicit);
 assert.ok(extendedReadback(log.row,implicit,log.undo));
 assert.throws(()=>extendedReadback(log.row,implicit.replace('198.18.78.5','198.18.78.6'),log.undo));
 assert.throws(()=>extendedReadback(log.row,log.post.replace('remote-port 514','remote-port 1514'),log.undo));
 assert.throws(()=>extendedReadback(log.row,log.post.replace('qa_studio','other'),log.undo));
});
