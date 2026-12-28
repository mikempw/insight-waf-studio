import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {operations} from '../public/afm-operations.mjs';
import {aclVectors} from '../public/rc91-acl-vectors.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import transactions from './rc91-ve-acl.json' with {type:'json'};
import shared from './rc91-ve-shared.json' with {type:'json'};
import recoveries from './rc46-recovery.json' with {type:'json'};

const [address,list,policy,profile]=operations;
const afm='sys provision afm { level nominal }\n';
const dos='sys provision dos { level nominal }\n';
const base=afm+dos;
const example=op=>({module:op.module,task:op.task,object:op.object,value:op.value});
const rows=operations.map(example);
const vector=id=>aclVectors().find(v=>v.id===id).commands;

// Synthetic readbacks exercise the strict comparison, not appliance evidence.
const clients='security firewall address-list Common/qa_addr {\n    addresses {\n        192.0.2.17\n    }\n}\n';
const rules='security firewall rule-list /Common/qa_rules { rules { qa_allow { action accept ip-protocol tcp source { address-lists { Common/qa_addr } } } } }\n';
const detached='security firewall policy Common/qa_guard { rules { qa_filter { rule-list /Common/qa_rules } } }\n';
const description='security dos profile /Common/qa_dos { description qa }\n';
const post=base+clients+rules+detached+description;

test('AFM forward grammar and inverse order match the fixed controls without promoting staging failures',()=>{
 const commands=operations.slice(0,3).map((op,i)=>op.compile(rows[i]));
 const undo=operations.slice(0,3).map((op,i)=>op.inverse(rows[i],afm,rows.slice(0,i))).reverse();
 assert.deepEqual(commands,vector('policy-forward'));
 assert.deepEqual([...commands,...undo],vector('policy-canonical'));
 assert.deepEqual(transactions.profiles,['asm,ltm','apm,ltm']);
 assert.equal(transactions.validationOnly,true);
 assert.equal(transactions.rollbackVerified,false);
 assert.equal(transactions.deploymentEnabled,false);
 const statuses=id=>transactions.reports.map(report=>report.find(r=>r[0]===id)[1]);
 assert.deepEqual(statuses('isolated-address'),['ACCEPTED','UNCLASSIFIED']);
 assert.deepEqual(statuses('policy-forward'),['UNCLASSIFIED','UNCLASSIFIED']);
});

test('DoS scope matches the recovered, detached description declaration only',()=>{
 const item=mergeExamples.find(v=>v.tasks.includes('afm/DoS profile'));
 assert.equal(item.text,description);
 const digest=createHash('sha256').update(description).digest('hex');
 assert.equal(item.sha256,digest);
 assert.ok(recoveries.some(([key,result,count])=>key==='17.5.1.6/0.0.25/asm,dos,ltm/'+digest&&result==='live'&&count===1));
 assert.deepEqual(shared.profiles,['asm,ltm','apm,ltm']);
 assert.equal(shared.rollbackVerified,false);
 assert.deepEqual(shared.reports.map(report=>report.rows.filter(([key])=>key==='dos'||key==='dos-inverse')),[
  [['dos','ACCEPTED',null],['dos-inverse','MCPD_REJECTED','01070295:3']],
  [['dos','UNCLASSIFIED','1:UNEXPECTED'],['dos-inverse','UNCLASSIFIED','1:UNEXPECTED']]
 ]);
 assert.deepEqual(profile.requires,['dos']);
 assert.equal(profile.compile(profile),'create security dos profile /Common/qa_dos description qa');
 assert.equal(profile.inverse(profile,dos),'delete security dos profile /Common/qa_dos');
 assert.throws(()=>profile.inverse(profile,'sys provision asm { level nominal }\n'));
 assert.equal(profile.readback(profile,post.replace('description qa','description qa application { }')),false);
});

test('only canonical new objects round-trip and only the matching object can be removed',()=>{
 for(const [i,op] of operations.entries()){
  const row=rows[i];
  const text=op.compile(row);
  assert.deepEqual(op.parse(text),{object:row.object,value:row.value});
  assert.equal(op.compile(op.parse(text)),text);
  assert.deepEqual(operations.filter(x=>x.parse(text)),[op]);
  for(const command of [undefined,[],text+' ',text+'\n',' '+text,text+'\n'+text,text.replace('create','modify'),
   text.replace('create','delete'),text+' app-service /Common/other']){
   assert.equal(op.parse(command),null);
  }
  for(const object of ['all','/Common/none','/Common/DEFAULT','/Other/example','/Common/folder/item',
   '/Common/qa;quit','/Common/0','/Common/a\n','/Common/*','/Common/'+('A'.repeat(64)),null]){
   assert.throws(()=>op.compile({...row,object}));
  }
  for(const value of ['','a b',row.value+'\n',row.value+' } {',row.value+';quit',{},null]){
   assert.throws(()=>op.compile({...row,value}));
  }
  assert.throws(()=>op.inverse({...row,command:text+' '},base,rows.slice(0,i)),/AFM_COMMAND/);
  assert.throws(()=>op.inverse(row,post,rows.slice(0,i)),/AFM_EXISTS/);
  assert.throws(()=>op.inverse(row,base,rows.slice(0,i+1)),/AFM_EXISTS/);
  assert.equal(op.readback(row,post),true);
  assert.equal(op.readback(row,post.replaceAll('Common/qa_', 'Common/qa_other_')),false);
  assert.equal(op.readback(row,base),false);
 }
 assert.equal(list.parse(list.compile(list).replace('accept','drop')),null);
 assert.equal(policy.parse(policy.compile(policy).replace('place-after last','place-before first')),null);
 for(const value of ['0.0.0.0','127.0.0.1','169.254.1.1','224.0.0.1','255.255.255.255',
  '192.0.2.256','192.0.02.1','192.0.2.1/32','::1','192.0.2.1%0']){
  assert.throws(()=>address.compile({...rows[0],value}));
 }
});

test('dependencies must be fresh, correctly typed and ordered, including transitive references',()=>{
 const [a,l,p]=rows;
 for(const prior of [[],[l],[a],[l,a],[a,l,l],[a,a,l],[a,{...l,object:'/Common/other'}],
  [a,{...l,module:'ltm'}],[a,{...l,command:'modify security firewall rule-list /Common/qa_rules'}]]){
  assert.throws(()=>policy.inverse(p,base,prior));
 }
 assert.throws(()=>list.inverse(l,base+clients,[]),/AFM_DEPENDENCY/);
 assert.throws(()=>policy.inverse(p,base+clients,[a,l]),/AFM_EXISTS/);
 assert.equal(policy.readback(p,base+rules+detached),false);
 assert.equal(policy.readback(p,post.replace('action accept','action drop')),false);
 assert.equal(policy.readback(p,post.replace('qa_filter','qa_second')),false);
 assert.equal(policy.readback(p,post.replace('qa_filter {','second { } qa_filter {')),false);
 assert.equal(address.readback(a,post.replace('192.0.2.17','192.0.2.18')),false);
 assert.equal(address.readback(a,post.replace('192.0.2.17','192.0.2.17 192.0.2.18')),false);
});

test('unavailable, ambiguous and malformed inventory cannot authorize removal or confirm a post-image',()=>{
 for(const broken of [undefined,null,'','\n','sys provision afm { level none }',dos,afm+afm,afm+'unexpected',
  afm+'security firewall address-list qa_addr { }',afm+'security firewall address-list /Common/qa_addr {',
  afm+'misc { bad } }',afm+'description "fake" { }',afm+clients+clients,
  afm+'unexpected\n'+clients,afm+clients.replace('qa_addr','QA_ADDR')]){
  assert.throws(()=>address.inverse(rows[0],broken));
  assert.equal(address.readback(rows[0],broken),false);
 }
 assert.equal(address.readback(rows[0],base+'other { '+clients+' }\n'),false);
 assert.equal(address.readback(rows[0],post.replaceAll('\n','\r\n')),true);
 const quoted='ltm node Common/example { description "literal } text { " }\n';
 assert.equal(policy.readback(rows[2],quoted+post),true);
 assert.equal(address.readback(rows[0],base+clients+clients.replace('Common/','/Common/')),false);
 assert.equal(address.readback(rows[0],post.replace('level nominal','level minimum')),false);
});
