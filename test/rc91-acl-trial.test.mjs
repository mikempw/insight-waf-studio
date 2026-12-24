import {simulatedPty} from './rc91-mock-pty.mjs';
import {spawnSync} from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';
import {checkAclReceipt,checkOrderReceipt,confirmAcl,confirmOrder,aclScript,protocolScript} from './rc91-protocol-trial.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const vectors=[...aclVectors(),...aclControlVectors()],script=aclScript();
const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
test('ACL validation is restricted to reviewed transactions and the original pinned guard',()=>{
 const request=JSON.parse(request88('acl-rc91').trimEnd().split('\n').at(-1));
 assert.deepEqual(request.params,{name:'bigip_lab_acl_rc91',arguments:{}});
 assert.equal(isInspection('acl91'),true);
 assert.throws(()=>request88('acl-rc91 --custom'));
 assert.throws(()=>aclVectors([]));
 assert.throws(()=>aclScript([]));
 assert.equal(hash(script),'dffae29e09796be2bf85a8559541fdb9a0abf0abd22c32e760cb0d39b5f33980');
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.equal(guard(script)[1],guard(protocolScript())[1]);
 assert.ok(script.includes('/qa_/ { used=1 }'));
 assert.ok(script.includes('if [[ "$decision" = CLEAN ]]; then\n    send_line'));
 assert.ok(script.includes('decision=INCONCLUSIVE\n        break'));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  vectors.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 assert.equal(new Set(vectors.map(r=>r.id)).size,40);
 assert.equal(new Set(vectors.map(r=>r.commands.join('\n'))).size,40);
 for(const {id,commands} of vectors){
  const live=new Set();
  assert.ok(commands.length<=12&&Object.isFrozen(commands));
  for(const line of commands){
   const match=/^(create|delete) ((?:ltm (?:node|pool|virtual)|security firewall (?:address-list|rule-list|policy)) \/Common\/qa_[a-z_]+)( [a-zA-Z0-9._:/{} -]{1,700})?$/.exec(line);
   assert.ok(match);
   if(match[1]==='create'){
    assert.ok(!live.has(match[2]));
    live.add(match[2]);
   }else{
    assert.equal(match[3],undefined);
    assert.ok(live.delete(match[2]));
   }
  }
  if(commands.some(line=>line.startsWith('delete '))){
   assert.equal(live.size,id.endsWith('-residual')?1:0);
   const prefix=vectors.find(v=>v.id===id.split('-')[0]+'-forward').commands;
   assert.deepEqual(commands.slice(0,prefix.length),prefix);
  }
 }
});

test('acceptance requires ordered discard confirmations, never partial diagnostics or drift',()=>{
 const lines=['PTY '+snapshot,...vectors.map(({id})=>'DISCARDED '+id),'UNCHANGED',''];
 const run=rows=>confirmAcl(rows.join('\n'),snapshot);
 assert.ok(run(lines).every(r=>r[1]==='ACCEPTED'));
 assert.throws(()=>confirmOrder(lines.join('\n'),snapshot));
 for(const i of lines.keys())assert.throws(()=>run(lines.filter((_,j)=>j!==i)));
 assert.equal(run(lines.with(1,'INCONCLUSIVE list-forward'))[0][1],'INCONCLUSIVE');
 assert.deepEqual(run(lines.with(1,'DETAIL list-forward 1 SYNTAX_ADDRESS'))[0],
  ['list-forward','UNCLASSIFIED','1:SYNTAX_ADDRESS']);
 for(const bad of ['3 WARNING','100 WARNING','01 UNKNOWN','1 AUTHORIZED','1 WARNING x','2 UNKNOWN ']){
  assert.throws(()=>run(lines.with(1,'DETAIL list-forward '+bad)));
 }
 for(const changed of [lines.with(1,lines[2]),lines.with(-2,'CHANGED'),
   lines.with(1,'REJECTED list-forward 01020036:4'),lines.with(1,'REJECTED list-forward 01020036:3 more')])
  assert.throws(()=>run(changed));
});

test('ACL observations cannot claim a committed transaction, recovery or another profile',()=>{
 const receipt=JSON.parse(readFileSync(new URL('rc91-ve-acl.json',import.meta.url),'utf8'));
 assert.equal(checkAclReceipt(receipt),receipt);
 assert.throws(()=>checkOrderReceipt(receipt));
 for(const edit of [r=>r.reports.reverse().pop(),r=>r.reports[0].reverse(),r=>r.profiles.reverse(),
    r=>r.unchanged=false,r=>r.status='PASS',r=>r.applied=true,r=>r.rollbackVerified=true,
    r=>r.deploymentEnabled=true,r=>r.vectorDigest='a'.repeat(64)]){
  const changed=structuredClone(receipt);
  edit(changed);
  assert.throws(()=>checkAclReceipt(changed));
 }
});

test('the initial transcript and predictions remain distinct from classified follow-up controls',()=>{
 const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
 const raw=read('rc91-ve-acl-initial.json'),initial=JSON.parse(raw);
 assert.equal(hash(raw),'f451b4fa132cadd2e9f365ee36c1804df138a49489ccc89d5aa81dfbaaf7c223');
 assert.equal(initial.vectorDigest,hash(JSON.stringify(aclVectors())));
 assert.equal(initial.unchanged,true);
 assert.throws(()=>checkAclReceipt(initial));
 for(const results of initial.reports)
  assert.deepEqual(results,aclVectors().map(({id})=>[id,'INCONCLUSIVE',null]));
 const controls=read('rc91-acl-control-plan.json');
 assert.equal(hash(controls),'7efd0450f1ba9e5d4509cb6d9e47a64c2b5b36e6c81b68f513dbd2950edd8b50');
 assert.deepEqual(JSON.parse(controls).rows.map(r=>r.proposal),aclControlVectors().map(v=>hash(v.commands.join('\n'))));
});

test('diagnostics distinguish failed staging from submission without disclosing text or crediting unconfirmed responses',
 {skip:process.platform!=='linux'},()=>{
 const simulated=simulatedPty(script);
 const run=(FAULT,MESSAGE)=>spawnSync('/bin/bash',['-c',simulated],{encoding:'utf8',timeout:5000,env:{FAULT,MESSAGE}});
 for(const [fault,message,expected] of [
  ['','','CLEAN'],['','01020036:3: hidden','REJECTED 01020036:3'],
  ['','Warning: hidden 01020036:3: hidden','DETAIL 0 WARNING'],
  ['first','Syntax Error: address-list hidden','DETAIL 1 SYNTAX_ADDRESS'],
  ['first','Syntax Error: rule-list hidden','DETAIL 1 SYNTAX_RULE'],
  ['empty','Warning: hidden','DETAIL 1 WARNING'],
  ['empty','not provisioned hidden','DETAIL 1 UNAVAILABLE'],
  ['first','hidden','DETAIL 1 UNKNOWN'],['second','','DETAIL 2 UNKNOWN']
 ]){
  const r=run(fault,message);
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stderr,'');
  assert.equal(r.stdout,expected+'\n');
 }
 for(const fault of ['lost','discard','nocheck']){
  const r=run(fault,'01020036:3: hidden');
  assert.notEqual(r.status,0);
  assert.equal(r.stdout,'');
 }
});
