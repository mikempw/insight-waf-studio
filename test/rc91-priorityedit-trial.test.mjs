import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {priorityVectors,priorityEdit} from '../public/rc91-priority-vectors.mjs';
import {priorityeditScript,confirmPriorityedit,httpScript} from './rc91-protocol-trial.mjs';
import {services} from './rc63-services.mjs';
import {priority} from './rc32-live.mjs';
import {change,undo} from './rc49-service.mjs';

test('only recreated priority services and bounded edits reach validate and discard',()=>{
 assert.deepEqual(JSON.parse(request88('priorityedit-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_priorityedit_rc91',arguments:{}});
 assert.ok(isInspection('priorityedit91'));
 assert.ok(!isInspection('priorityedit91-commit'));
 assert.throws(()=>priorityeditScript([]));
 assert.throws(()=>priorityVectors([]));
 const script=priorityeditScript(),rows=priorityVectors();
 assert.equal(createHash('sha256').update(script).digest('hex'),'57753de76fe52b8e35c91fc3a994ff5beaaf4289122e642e1d3f273ef64d052c');
 assert.equal(rows.length,56);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,56);
 assert.equal(new Set(rows.map(r=>r.id)).size,56);
 assert.deepEqual(rows.filter(r=>/-(setup|edit|inverse)$/.test(r.id)).map(r=>r.commands),
  services().filter(r=>!r.stage.endsWith('-cleanup')).map(r=>r.commands));
 assert.deepEqual(rows[2].commands,[...priority.map(line=>line.replace(/ tag 329[01] /,' ')),change,undo]);
 assert.equal(priorityEdit().change,change);
 assert.equal(priorityEdit().rollback,undo+'\n');
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(httpScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...rows.map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmPriorityedit(out,snap).length,56);
 for(const bad of [out.replace('UNCHANGED',''),out.replace(rows[0].id,'other'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirmPriorityedit(bad,snap));
});
