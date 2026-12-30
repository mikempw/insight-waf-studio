// The historical rows are merge exercises. These unit tests check the
// narrower typed adapter with synthetic recursive listings only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {operations} from '../public/ltm-operations.mjs';
import {mergeExamples} from '../public/merge-examples.mjs';
import observations from './rc46-recovery.json' with {type:'json'};

const find=task=>operations.find(o=>o.task===task);
const avr=find('Analytics profile'),log=find('Logging profile'),rule=find('iRule');
const alias=find('Rule reference'),attach=find('Rule attachment');
const level=name=>'sys provision '+name+' {\n    level nominal\n}\n';
const levels=level('ltm')+level('asm')+level('avr');
const parent='ltm profile analytics Common/analytics { }\n';
const declarations=new Map([
 [avr,'ltm profile analytics Common/qa_avr {\n    defaults-from Common/analytics\n}\n'],
 [log,'security log profile Common/qa_log {\n    description qa\n}\n'],
 [rule,'ltm rule Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\n']
]);
const existing=declarations.get(rule);
const listener=`ltm virtual Common/qa_vip {
    destination Common/192.0.2.10:http
    ip-protocol tcp
    last-modified-time 2026-10-12:11:00:00
    pool Common/origin
    profiles {
        Common/http { }
        Common/tcp { }
    }
    source 192.0.2.0/24
    source-address-translation {
        type automap
    }
    vlans {
        Common/client
    }
    vlans-enabled
}
`;
const before=level('ltm')+existing+listener;
const attachment='    rules {\n        Common/qa_rule\n    }\n';
const after=before.replace('    source ',attachment+'    source ').replace(':11:00:00',':12:00:01');

test('bounded tasks have prior standalone merge and delete evidence on the listed module profile',()=>{
 assert.equal(operations.length,5);
 for(const op of operations){
  const record=mergeExamples.find(x=>x.tasks.includes(op.module+'/'+op.task));
  assert.ok(record);
  assert.equal(createHash('sha256').update(record.text).digest('hex'),record.sha256);
  const key='17.5.1.6/0.0.25/'+(op===avr?'asm,avr,ltm':'asm,ltm')+'/'+record.sha256;
  assert.deepEqual(observations.find(([id])=>id===key),[key,'live',op===attach?2:1]);
 }
 assert.equal(find('Reporting settings'),undefined);
});

test('canonical round trips never consume scripts, ambiguous paths or extra commands',()=>{
 const commands=[
  [avr,'create ltm profile analytics /Common/qa_avr defaults-from /Common/analytics'],
  [log,'create security log profile /Common/qa_log description qa'],
  [rule,'create ltm rule /Common/qa_rule { when HTTP_REQUEST { return } }'],
  [alias,'create ltm rule /Common/qa_rule { when HTTP_REQUEST { return } }'],
  [attach,'modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }']
 ];
 for(const [op,command] of commands){
  assert.equal(op.compile(op),command);
  assert.deepEqual(op.parse(command),{object:op.object,value:op.value});
  assert.equal(op.compile(op.parse(command)),command);
  for(const bad of [null,' '+command,command+'\n',command+' ;',command.replace(' ','  '),
   command.replace('/Common/','/Other/'),command.replace('return','return 1'),command.replace('qa_','qa/'),
   command+'\ndelete ltm rule /Common/other'].filter(s=>s!==command))assert.equal(op.parse(bad),null);
  for(const object of ['/Common/all','/Common/../other','/Common/x y','/Common/$id','/Common/1x',
    '/Common/'+'a'.repeat(64),1,null,[]])assert.throws(()=>op.compile({...op,object}));
  for(const value of ['a;b','{ return }','a\nb',null,{},42])assert.throws(()=>op.compile({...op,value}));
  assert.throws(()=>op.compile({...op,task:'unknown'}));
  assert.throws(()=>op.inverse({...op,command:command+' extra'},levels+parent));
 }
 assert.throws(()=>avr.compile({...avr,object:'/Common/analytics'}));
 assert.throws(()=>avr.compile({...avr,value:'/Common/other'}));
 assert.throws(()=>rule.compile({...rule,value:'CLIENT_ACCEPTED'}));
 for(const name of ['/Common/recursive','/Common/glob','/Common/Regex']){
  assert.throws(()=>rule.compile({...rule,object:name}));
  assert.throws(()=>attach.compile({...attach,value:name}));
 }
});

test('a create requires a fresh object, provisioned dependencies and exact top-level readback',()=>{
 for(const [op,body] of [...declarations,[alias,existing]]){
  const base=levels+parent;
  assert.equal(op.inverse(op,base),'delete '+op.kind+' '+op.object);
  assert.equal(op.readback(op,base+body),true);
  assert.equal(op.readback(op,base+body.replaceAll('Common/','/Common/')),true);
  assert.equal(op.readback(op,(base+body).replaceAll('\n','\r\n')),true);
  assert.throws(()=>op.inverse(op,base+body));
  assert.throws(()=>op.inverse(op,base+body.replace('qa_','QA_')));
  assert.throws(()=>op.inverse(op,base,[op]));
  for(const name of op.requires){
   for(const incorrect of ['',level(name).replace('nominal','none'),level(name).repeat(2)]){
    const stale=base.replace(level(name),incorrect);
    assert.throws(()=>op.inverse(op,stale));
    assert.equal(op.readback(op,stale+body),false);
   }
  }
  for(const altered of ['',body+body,body.slice(0,-2),body.replace('qa_','other_'),
   body.replace('\n}', '\n    description other\n}'),'ltm pool Common/other {\n'+body+'}\n']){
   assert.equal(op.readback(op,base+altered),false);
  }
 }
 assert.throws(()=>rule.inverse(rule,levels,[alias]));
 assert.throws(()=>rule.inverse(rule,levels,[{...alias,object:'/Common/QA_rule'}]));
 assert.throws(()=>avr.inverse(avr,levels));
 assert.equal(avr.readback(avr,levels+declarations.get(avr)),false);
 assert.equal(avr.readback(avr,levels+parent+declarations.get(avr).replace('Common/analytics','Common/custom')),false);
 assert.equal(log.readback(log,levels+declarations.get(log).replace('description qa','description qb')),false);
 assert.equal(log.readback(log,levels+'security log profile "Common/Log all requests" { }\n'+declarations.get(log)),true);
 assert.equal(rule.readback(rule,levels+existing.replace('return','return 1')),false);
 assert.equal(rule.readback(rule,levels+existing.replace('return','return; return')),false);
});

test('attachment requires a pre-existing return-only rule and a plain TCP and HTTP virtual without rules',()=>{
 assert.equal(attach.inverse(attach,before),'modify ltm virtual /Common/qa_vip rules none');
 const malicious='modify ltm virtual /Common/other rules none';
 assert.equal(attach.inverse({...attach,undo:malicious},before),'modify ltm virtual /Common/qa_vip rules none');
 assert.throws(()=>attach.inverse(attach,before.replace('Common/qa_rule',malicious)));
 assert.equal(attach.readback(attach,after,before),true);
 assert.equal(attach.readback(attach,after),false);
 for(const stale of [before.replace(existing,''),before.replace(listener,''),before+existing,
   before+existing.replace('qa_rule','QA_rule'),before+listener.replace('qa_vip','QA_vip'),
   before.replace('HTTP_REQUEST','HTTP_RESPONSE'),before.replace('return','return 1'),
   before.replace('Common/tcp','Common/fastL4'),before.replace('Common/http','Common/tcp'),
   before.replace('ip-protocol tcp','ip-protocol udp'),after,after.replace('Common/qa_rule\n','Common/other\n')]){
  assert.throws(()=>attach.inverse(attach,stale));
  assert.equal(attach.readback(attach,after,stale),false);
 }
 for(const drift of [before,after.replace('Common/qa_rule\n','Common/other\n'),
   after+existing.replace('qa_rule','QA_rule'),after+listener.replace('qa_vip','QA_vip'),
   after.replace(attachment,attachment.repeat(2)),after.replace('Common/qa_rule\n','Common/qa_rule Common/other\n'),
   after.replace('Common/origin','Common/replaced'),after.replace('automap','none'),after.replace('192.0.2.10','192.0.2.11'),
   after.replace('Common/client','Common/other'),after.replace('return','return 0'),after.replace('2026-10-12','bad')]){
  assert.equal(attach.readback(attach,drift,before),false);
 }
});
