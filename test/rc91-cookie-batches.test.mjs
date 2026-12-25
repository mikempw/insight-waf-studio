import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {cookieBatches} from './rc91-cookie-batches.mjs';
import {dualTls,dualUndo} from './rc29-network.mjs';
import {faststackScript,httpScript} from './rc91-protocol-trial.mjs';

test('cookie transactions are fixed, isolated, validate-only and discarded',()=>{
 const name='fpcookie';
 assert.deepEqual(JSON.parse(request88(name+'-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_fpcookie_rc91',arguments:{}});
 assert.ok(isInspection('fpcookie91'));
 assert.ok(!isInspection('fpcookie91-commit'));
 assert.throws(()=>faststackScript(name,[]));
 assert.throws(()=>cookieBatches([]));
 const script=faststackScript(name),rows=cookieBatches();
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,28);
 assert.equal(new Set(rows.map(r=>r.id)).size,28);
 assert.deepEqual(rows[0].commands,dualTls);
 assert.deepEqual(rows[1].commands,[...dualTls,...dualUndo]);
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(httpScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {id,commands} of rows){
  if(commands.length<8){
   assert.match(commands[0],/^create ltm persistence cookie \/Common\/qa_browser /);
   assert.ok(commands.slice(1).every(c=>/^modify ltm persistence cookie \/Common\/qa_browser cookie-name Shop(Backup|Route) hash-offset [123] hash-length (8|12)$/.test(c)));
   continue;
  }
  assert.deepEqual(commands.filter(c=>!c.startsWith('create ')),id.endsWith('-combined')?dualUndo:[]);
  assert.ok(commands.every(c=>/^(?:create|delete) (?:net (?:vlan|self)|ltm (?:node|pool|virtual|persistence cookie)) \/Common\/qa_[a-z_]+(?: [a-zA-Z0-9._:/{} -]+)?$/.test(c)));
 }
});
