import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {fixture} from './rc30-live-ltm.mjs';
import {dualUndo} from './rc29-network.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import {affinityScript,confirmAffinity,httpScript,confirmHttp} from './rc91-protocol-trial.mjs';

test('only pinned TMSH source and FastHTTP controls reach the inspection wrapper',()=>{
 assert.deepEqual(JSON.parse(request88('affinity-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_affinity_rc91',arguments:{}});
 assert.ok(isInspection('affinity91'));
 assert.ok(!isInspection('affinity91-commit'));
 assert.throws(()=>affinityScript([]));
 assert.throws(()=>affinityVectors([]));
 const script=affinityScript(),rows=affinityVectors();
 assert.equal(rows.length,40);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,rows.length);
 assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
 for(const key of ['source','fast']){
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
 assert.equal(confirmAffinity(out,snap).length,40);
 assert.throws(()=>confirmHttp(out,snap));
 for(const bad of [out.replace('UNCHANGED',''),out.replace('source','fast'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirmAffinity(bad,snap));
});
