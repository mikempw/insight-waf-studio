import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {priority,priority6} from './rc32-live.mjs';
const fixture=id=>id==='four'?priority:priority6;
import {dualUndo} from './rc29-network.mjs';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import {dualScript,confirmDual,httpScript,confirmHttp} from './rc91-protocol-trial.mjs';

test('only pinned TMSH IPv4 and IPv6 priority controls reach the inspection wrapper',()=>{
 assert.deepEqual(JSON.parse(request88('dual-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_dual_rc91',arguments:{}});
 assert.ok(isInspection('dual91'));
 assert.ok(!isInspection('dual91-commit'));
 assert.throws(()=>dualScript([]));
 assert.throws(()=>dualVectors([]));
 const script=dualScript(),rows=dualVectors();
 assert.equal(rows.length,44);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,rows.length);
 assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
 for(const key of ['four','six']){
  assert.deepEqual(rows.find(r=>r.id===key).commands,fixture(key));
  assert.deepEqual(rows.find(r=>r.id===key+'-combined').commands,[...fixture(key),...dualUndo]);
 }
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(httpScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const r of rows){
  assert.ok(r.commands.slice(0,8).every(c=>c.startsWith('create ')));
  assert.deepEqual(r.commands.slice(8),r.id.endsWith('-combined')?dualUndo:[]);
 }
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...rows.map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmDual(out,snap).length,44);
 assert.throws(()=>confirmHttp(out,snap));
 for(const bad of [out.replace('UNCHANGED',''),out.replace('four','six'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirmDual(bad,snap));
});
