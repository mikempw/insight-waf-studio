import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {editScript,confirmEdit,aclScript} from './rc91-protocol-trial.mjs';

test('only fixed staged LTM edits use the original inspection guard, validate-only and discard',()=>{
 const request=JSON.parse(request88('edit-rc91').trimEnd().split('\n').at(-1));
 assert.deepEqual(request.params,{name:'bigip_lab_edit_rc91',arguments:{}});
 assert.equal(isInspection('edit91'),true);
 assert.equal(isInspection('edit91-custom'),false);
 assert.throws(()=>request88('edit-rc91 --custom'));
 assert.throws(()=>editScript([]));
 const script=editScript();
 assert.equal(createHash('sha256').update(script).digest('hex'),'5f8f0e98022548a36249a1d378409eb0e7180a48f02b9a1a4e82ce9c16d4e1b0');
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(aclScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  editVectors().map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snapshot,...editVectors().map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmEdit(out,snapshot).length,44);
 for(const s of [out.replace('UNCHANGED',''),out.replace('DISCARDED','COMMITTED'),out.replace('service-forward','other')])assert.throws(()=>confirmEdit(s,snapshot));
});
