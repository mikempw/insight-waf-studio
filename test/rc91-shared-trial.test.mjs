import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {checkSharedReceipt,parseShared,sharedScript} from './rc91-protocol-trial.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const raw=readFileSync(new URL('rc91-ve-shared.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const receipt=JSON.parse(raw);
test('fixed namespace inspection uses only the existing four detached objects with matched removals',()=>{
 assert.equal(isInspection('shared91'),true);
 assert.equal(isInspection('shared91-write'),false);
 assert.deepEqual(JSON.parse(request88('shared-rc91').trimEnd().split('\n').at(-1)).params,
  {name:'bigip_lab_shared_rc91',arguments:{}});
 assert.throws(()=>sharedScript('custom'));
 const script=sharedScript();
 assert.equal(hash(script),'0db84fd9b8d693c19e457242faf49a373b5c705f816f8ae18b64234072881b1b');
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 const rows=script.split('\n').filter(line=>line.startsWith('trial '));
 assert.equal(rows.length,8);
 for(let i=0;i<rows.length;i+=2){
  const [,id,path,body]=/^trial (log|dos|category|review-category) 'create (.+? \/Common\/(?:qa|rc91)_[a-z]+) ((?:description|display-name) qa)'$/.exec(rows[i]);
  assert.equal(rows[i+1],"trial "+id+"-inverse 'create "+path+" "+body+"' 'delete "+path+"'");
 }
});

test('both original profiles retain every diagnostic and the before and after guard',()=>{
 assert.equal(hash(raw),'a6609bb7973cad16f9eece94c34e10de8c0de8df66d5c0b42613770b646e4bdd');
 assert.equal(checkSharedReceipt(receipt),receipt);
 const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 for(const report of receipt.reports){
  const lines=['PTY '+snapshot,...report.namespaces.map(parts=>'NAMESPACE '+parts.join(' ')),
   ...report.rows.map(([id,result,detail])=>result==='ACCEPTED'?'DISCARDED '+id:result==='MCPD_REJECTED'?
     'REJECTED '+id+' '+detail:'DETAIL '+id+' '+detail.replace(':',' ')),'UNCHANGED',''];
  const parse=a=>parseShared(a.join('\n'),snapshot);
  assert.deepEqual(parse(lines),report);
  for(let i=0;i<lines.length;i++)assert.throws(()=>parse(lines.toSpliced(i,1)));
  for(const bad of [lines.with(1,lines[2]),lines.with(-2,'CHANGED'),lines.with(1,'NAMESPACE security-log-profile text'),
    lines.with(16,'DETAIL log 2 ERROR'),lines.with(16,'DETAIL log 1 OK'),lines.with(16,'DISCARDED log-inverse')])
   assert.throws(()=>parse(bad));
 }
 const modified=structuredClone(receipt);
 modified.reports[0].rows[0]=['log','INCONCLUSIVE',null];
 assert.throws(()=>checkSharedReceipt(modified));
 for(const key of ['rollbackVerified','deploymentEnabled','reentryAuthorized','exclusiveWriterProven','serviceRecoveryVerified']){
  assert.equal(receipt[key],false);
  assert.throws(()=>checkSharedReceipt({...receipt,[key]:true}));
 }
});
