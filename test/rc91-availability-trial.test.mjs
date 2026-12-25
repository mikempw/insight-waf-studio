import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {availabilityVectors} from '../public/rc91-availability-vectors.mjs';
import {availabilityScript,confirmAvailability,httpScript} from './rc91-protocol-trial.mjs';
test('only availability services and bounded edits reach validate and discard',()=>{
 assert.deepEqual(JSON.parse(request88('availability-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_availability_rc91',arguments:{}});
 assert.ok(isInspection('availability91'));
 assert.ok(!isInspection('availability91-commit'));
 assert.throws(()=>availabilityScript([]));
 assert.throws(()=>availabilityVectors([]));
 const script=availabilityScript(),rows=availabilityVectors();
 assert.equal(createHash('sha256').update(script).digest('hex'),'8451c9256e9160562e0928d7d0191513035f14a4954efb196f2135e7f7a6d5b3');
 assert.equal(rows.length,52);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,52);
 assert.equal(new Set(rows.map(r=>r.id)).size,52);
 for(const row of rows){
  assert.equal(row.commands.slice(0,8).filter(c=>c.startsWith('create ')).length,8);
  for(const line of row.commands.slice(8))assert.match(line,/^modify ltm (node|pool) \/Common\/qa_/);
 }
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(httpScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...rows.map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmAvailability(out,snap).length,52);
 for(const bad of [out.replace('UNCHANGED',''),out.replace(rows[0].id,'other'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirmAvailability(bad,snap));
});
