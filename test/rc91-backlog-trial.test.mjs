import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {backlogVectors} from '../public/rc91-backlog-vectors.mjs';
import {backlogScript,confirmBacklog,httpScript,confirmHttp} from './rc91-protocol-trial.mjs';

test('only pinned TMSH pool queue and recovery controls reach the inspection wrapper',()=>{
 assert.deepEqual(JSON.parse(request88('backlog-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_backlog_rc91',arguments:{}});
 assert.ok(isInspection('backlog91'));
 assert.ok(!isInspection('backlog91-commit'));
 assert.throws(()=>backlogScript([]));
 assert.throws(()=>backlogVectors([]));
 const script=backlogScript(),rows=backlogVectors();
 assert.equal(rows.length,37);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,rows.length);
 assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(httpScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const r of rows){
  assert.ok(r.commands.slice(0,4).every(c=>c.startsWith('create ')));
  assert.ok([4,5,6].includes(r.commands.length));
  assert.ok(r.commands.slice(4).every(c=>c.startsWith('modify ltm pool /Common/qa_origin ')));
 }
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...rows.map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmBacklog(out,snap).length,37);
 assert.throws(()=>confirmHttp(out,snap));
 for(const bad of [out.replace('UNCHANGED',''),out.replace('depth-edit','other'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirmBacklog(bad,snap));
});
