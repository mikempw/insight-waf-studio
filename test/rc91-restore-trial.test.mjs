import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';
import {restoreScript,confirmRestore,editScript} from './rc91-protocol-trial.mjs';
test('supplemental rollback comparisons validate and discard only the fixed batches',()=>{
 assert.deepEqual(JSON.parse(request88('restore-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_restore_rc91',arguments:{}});
 assert.equal(isInspection('restore91'),true);
 assert.throws(()=>restoreVectors('delete'));
 assert.throws(()=>restoreScript([]));
 const script=restoreScript();
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(editScript()));
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  restoreVectors().map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snapshot,...restoreVectors().map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmRestore(out,snapshot).length,16);
 assert.throws(()=>confirmRestore(out.replace('UNCHANGED',''),snapshot));
});
