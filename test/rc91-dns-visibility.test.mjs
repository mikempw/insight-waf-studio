import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {dnsAnswerScript} from './rc91-protocol-trial.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');

test('paired DNS preflight has no operator payload, commits or provisioning changes',()=>{
 assert.ok(isInspection('dnsanswer91'));
 assert.equal(isInspection('dnsanswer91-write'),false);
 assert.throws(()=>dnsAnswerScript('custom'));
 assert.deepEqual(JSON.parse(request88('dnsanswer-rc91').trimEnd().split('\n').at(-1)).params,
  {name:'bigip_lab_dnsanswer_rc91',arguments:{}});
 const script=dnsAnswerScript();
 assert.equal(hash(script),'9f3f5354ce5e920c5b16d490dc99ca9ef37e9d918b546eee4d712145d1f56740');
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 assert.equal(script.split('\n').filter(line=>line.startsWith('trial ')).length,22);
});

import {readFileSync} from 'node:fs';
import {parseDnsAnswer,checkDnsAnswerReceipt} from './rc91-protocol-trial.mjs';
import {hiddenDnsKinds} from '../public/verification.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';

test('every staged component is present in the existing accepted declarations on both VEs',async()=>{
 await prepareFull();
 const objects=new Set();
 for(const {part} of start.results){
  const cases=selectCases('rc88-full-asm-'+part);
  if(!cases.some(({text})=>/^gtm /m.test(text)))continue;
  const receipt=readReceipt(part);
  for(const [i,{text}] of cases.entries()){
   if(receipt.reports.every(rows=>rows[i][1]==='ACCEPTED'))
    for(const line of text.split('\n'))objects.add(line);
  }
 }
 const rows=dnsAnswerScript().split('\n').filter(s=>s.startsWith('trial '));
 for(let i=0;i<rows.length;i+=2){
  const [,id,path,body]=/^trial ([a-z-]+) 'create (.+? \/Common\/qa_\w+) (.+)'$/.exec(rows[i]);
  assert.ok(objects.has(path+' { '+body+' }'),id);
  assert.equal(rows[i+1],"trial "+id+"-inverse 'create "+path+" "+body+"' 'delete "+path+"'");
 }
});

test('both labs distinguish unavailable GTM syntax from an accepted LTM profile',()=>{
 const raw=readFileSync(new URL('rc91-ve-dnsanswer.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'c2f591cbadb12fdf811edba39dfcd4dc8ab53ff96e427f63c52052fe0a8ba3a3');
 const receipt=checkDnsAnswerReceipt(JSON.parse(raw));
 const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 for(const {namespaces,rows} of receipt.reports){
  assert.equal(namespaces.length,20);
  const hidden=namespaces.filter(([kind])=>kind.startsWith('gtm-'));
  assert.equal(hidden.length,18);
  assert.ok(hidden.every(([,result])=>result==='UNEXPECTED'));
  const kinds=hidden.map(([k])=>k.replaceAll('-',' '));
  assert.deepEqual(hiddenDnsKinds([...kinds,'ltm profile dns','gtm unknown'].map(k=>({
   code:'DNS_SCOPE',object:k+' /Common/test'
  }))),kinds);
  assert.deepEqual(namespaces.slice(-2),[['ltm-profile-dns','OK'],['ltm-virtual','OK']]);
  assert.ok(rows.slice(0,20).every(([,result,detail])=>result==='UNCLASSIFIED'&&detail==='1:UNEXPECTED'));
  assert.deepEqual(rows.slice(-2),[['profile','ACCEPTED',null],['profile-inverse','ACCEPTED',null]]);
  const lines=['PTY '+snapshot,...namespaces.map(ns=>'NAMESPACE '+ns.join(' ')),
   ...rows.map(([id,result])=>result==='ACCEPTED'?'DISCARDED '+id:'DETAIL '+id+' 1 UNEXPECTED'),'UNCHANGED',''];
  const parse=a=>parseDnsAnswer(a.join('\n'),snapshot);
  assert.deepEqual(parse(lines),{namespaces,rows});
  for(let i=0;i<lines.length;i++)assert.throws(()=>parse(lines.toSpliced(i,1)));
  assert.throws(()=>parse(lines.with(-2,'CHANGED')));
 }
 for(const field of ['deploymentEnabled','rollbackVerified','reentryAuthorized','unchanged','validationOnly'])
  assert.throws(()=>checkDnsAnswerReceipt({...receipt,[field]:!receipt[field]}));
});
