import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {operations,reviewOnly} from '../public/access-operations.mjs';
import {groups} from './rc29-module-groups.mjs';

const read=name=>JSON.parse(readFileSync(new URL('./'+name+'.json',import.meta.url),'utf8'));
const hash=text=>createHash('sha256').update(text+'\n').digest('hex');
const [filter,fraud,pem,lsn,napt]=operations;
const nominal=ids=>ids.map(id=>'sys provision '+id+' { level nominal }\n').join('');
const input=op=>({module:op.module,task:op.task,object:op.object,value:op.value});
const fixtures=[
 groups.filtering.inputs.swg,groups.edge.inputs.fps,groups.services.inputs.pem,
 read('ve-synthetic').cgnat.find(s=>s.endsWith('members { 192.0.2.0/28 } }')),
 groups.services.inputs.cgnat
];
test('the five isolated shapes correspond to historical live removals, not traffic or TMSH qualification',()=>{
 const captures=read('rc46-recovery').filter(([,mode,count])=>mode==='live'&&count===1).map(([key])=>key);
 const level=[filter.requires,groups.edge.levels,groups.services.levels,['asm','cgnat','ltm'],groups.services.levels];
 fixtures.forEach((text,index)=>{
  const key='17.5.1.6/0.0.25/'+level[index].join(',')+'/'+hash(text);
  if(index===0)assert.deepEqual(read('rc46-filter'),[[key,1]]);
  else assert.ok(captures.includes(key),key);
 });
 const reports=read('rc88-access-live').reports;
 assert.deepEqual(reports[0].accepted,['url-filter/forward','url-filter/combined']);
 assert.equal(reports[0].rollbackVerified,false);
 assert.throws(()=>filter.inverse(filter,nominal(['apm','ltm'])));
 assert.throws(()=>filter.inverse(filter,nominal([...filter.requires,'gtm'])));
 assert.doesNotThrow(()=>filter.inverse(filter,nominal(filter.requires)+'sys provision gtm { level none }'));
});

for(const [i,op] of [filter,fraud,pem,lsn,napt].entries()){
 test(op.task+' permits only the creation and deletion of a new detached object',()=>{
  const before=nominal(op.requires),data=input(op);
  const text=fixtures[i].replace('/Common/qa_pool',napt.object);
  const expected='create '+text.slice(0,-2).replace(' { ',' ').replace('members {','members add {').replace('rules {','rules add {');
  assert.equal(op.compile(data),expected);
  assert.deepEqual(op.parse(expected),{object:data.object,value:data.value});
  assert.equal(op.compile(op.parse(expected)),expected);
  assert.equal(op.inverse(data,before),'delete '+op.kind+' '+op.object);
  assert.throws(()=>op.inverse(data,before,[data]));
  assert.throws(()=>op.inverse({...data,command:expected+' extra'},before));
  for(const listing of [text,text.replace('/Common/','Common/'),text.replaceAll(' { ',' {\n    ').replaceAll(' }','\n}')]){
   const after=before+listing;
   assert.equal(op.readback(data,after),true);
   assert.throws(()=>op.inverse(data,after));
   assert.throws(()=>op.inverse(data,after.replace(data.object,data.object.toUpperCase())));
   assert.equal(op.readback({...data,command:'different'},after),false);
   assert.equal(op.readback(data,after+'\n'+listing),false);
   assert.equal(op.readback(data,after.slice(0,-1)),false);
  }
  for(const invalid of [before.replace('nominal','none'),'',before+before,
   before+'sys provision other {',before+'\n'+text+'\n'+text,before+'\n'+text.slice(0,-1)]){
   assert.throws(()=>op.inverse(data,invalid));
   assert.equal(op.readback(data,invalid+text),false);
  }
  for(const invalid of [text.replace(' { ',' { other yes '),text.replace(' { ',' { '+text.slice(text.indexOf(' { ')+3,-1)),
   'ltm rule Common/demo { '+text+' }','ltm rule Common/demo { description "'+text+'" }']){
   assert.equal(op.readback(data,before+invalid),false);
  }
  for(const bad of [null,expected+' ',expected+'\n',expected+' extra',expected+'; list sys provision',
    expected.replace('create','modify'),expected.replace('create','delete'),expected.replace(' ','  '),
    expected.replace(op.object,'/Common/all'),expected.replace(op.object,'/Other/object')])assert.equal(op.parse(bad),null);
  for(const field of ['object','value'])for(const v of [null,10,'*','none','/Common/all','/Common/sub/name',
   data[field]+'\n',data[field]+'\ncreate ltm node /Common/x',data[field]+' { }',';','"x"','@EPHEMERAL@']){
   assert.throws(()=>op.compile({...data,[field]:v}));
  }
 });
}

test('carrier previews reject object names and PEM gates excluded by the controller',()=>{
 for(const token of ['recursive','GLOB','Regex']){
  for(const op of [fraud,pem,lsn,napt])assert.throws(()=>op.compile({...op,object:'/Common/'+token}));
  assert.throws(()=>pem.compile({...pem,value:token}));
  assert.doesNotThrow(()=>fraud.compile({...fraud,value:token}));
 }
});

test('client translation rejects overlap, unknown masks, noncanonical addresses and unmodeled settings',()=>{
 const base=nominal(['cgnat']);
 const before=base+'ltm lsn-pool Common/other { members { 192.0.2.16/28 } }';
 const conflict=before.replace('192.0.2.16','192.0.2.0');
 for(const op of [lsn,napt]){
  assert.doesNotThrow(()=>op.inverse(op,before));
  assert.throws(()=>op.inverse(op,conflict));
  assert.throws(()=>op.inverse(op,before.replace('/28','/24')));
  assert.throws(()=>op.inverse(op,base,[{...input(lsn),object:'/Common/second'}]));
  for(const value of ['0.0.0.0/28','192.0.2.1/28','127.0.0.0/28','169.254.1.0/28','224.0.0.0/28',
   '192.0.2.016/28','256.1.1.0/28','192.0.2.0/24','192.0.2.0/28 { }'])assert.throws(()=>op.compile({...op,value}));
 }
 const naptEntry='ltm lsn-pool /Common/qa_lsn { client-connection-limit 100 mode napt members { 192.0.2.0/28 } translation-port-range 4000-5000 }';
 assert.equal(napt.readback(napt,before+'\n'+naptEntry),true);
 assert.equal(napt.readback(napt,conflict+'\n'+naptEntry),false);
 for(const [from,to] of [['100','101'],['napt','deterministic'],['4000-5000','1-65535'],['0/28','16/28']]){
  assert.equal(napt.readback(napt,base+naptEntry.replace(from,to)),false);
  const parsed=napt.parse(napt.compile(napt).replace(from,to));
  if(from==='0/28')assert.equal(parsed.value,'192.0.2.16/28');
  else assert.equal(parsed,null);
 }
 assert.equal(pem.parse(pem.compile(pem).replace('gate-status enabled','gate-status disabled')),null);
 assert.equal(fraud.parse(fraud.compile(fraud)+' alert yes'),null);
});

test('paired APM review requires a matching policy and log setting, and stops at the recorded inverse rejection',()=>{
 const [policy,profile]=reviewOnly;
 const base=nominal(['apm','ltm']);
 const log='apm log-setting Common/default-log-setting { }\n';
 const p='apm policy access-policy /Common/qa_access { type access-policy }\n';
 const a='apm profile access /Common/qa_ap { access-policy /Common/qa_access log-settings { /Common/default-log-setting } }';
 const capture=read('rc29-apm-controls').rows;
 assert.equal(capture[8].sha256,hash((p+a).replaceAll('qa_access','qa_missing')));
 assert.equal(capture[8].status,'ACCEPTED');
 const report=read('rc88-access-live').reports[1];
 assert.ok(report.accepted.includes('typed/forward'));
 assert.deepEqual(report.rejected.find(r=>r.label==='typed/combined'),{label:'typed/combined',code:'01070295:3'});
 assert.equal(policy.compile(policy),'create apm policy access-policy /Common/qa_access type access-policy');
 assert.equal(profile.compile(profile),'create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }');
 for(const op of reviewOnly){
  assert.ok(!operations.includes(op));
  assert.match(op.hold,/01070295/);
  assert.throws(()=>op.inverse(op,base+log),/01070295/);
  assert.equal(op.compile(op.parse(op.compile(op))),op.compile(op));
  assert.equal(op.readback(op,base+log+p+a),true);
  for(const bad of [p+a,log+p,log+a,log+p+a.replace('qa_access','other'),log+p+a.replace('default-log-setting','other')])
   assert.equal(op.readback(op,base+bad),false);
 }
 assert.equal(profile.parse('create apm profile access /Common/qa_ap log-settings add { /Common/default-log-setting }'),null);
 assert.equal(policy.parse(policy.compile(policy).replace('type access-policy','type per-request-policy')),null);
 for(const task of ['AAA server','Subscriber profile','Alert settings','Per-request policy']){
  assert.equal([...operations,...reviewOnly].some(op=>op.task===task),false);
 }
});
