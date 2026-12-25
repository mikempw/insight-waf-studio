import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {dual,dualUndo,httpVectors} from '../public/rc91-http-vectors.mjs';
import * as original from './rc29-network.mjs';
import {httpScript,confirmHttp,editScript} from './rc91-protocol-trial.mjs';

test('HTTP replay accepts no input and uses only the pinned validate-only, discard and inventory guard',()=>{
 assert.deepEqual(JSON.parse(request88('http-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_http_rc91',arguments:{}});
 assert.throws(()=>httpScript([]));
 assert.throws(()=>httpVectors([]));
 assert.deepEqual([dual,dualUndo],[original.dual,original.dualUndo]);
 const script=httpScript();
 const guard=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guard(script),guard(editScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 const rows=httpVectors();
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {commands} of rows){
  const created=new Set();
  for(const line of commands){
   if(line.startsWith('create '))created.add(line.split(' ').slice(1,4).join(' '));
   else assert.ok(line.startsWith('delete ')&&created.delete(line.slice(7)));
  }
 }
 assert.ok(isInspection('http91'));
 for(const fake of ['http91-write','http91 ','http91-commit'])assert.ok(!isInspection(fake));
});
test('retain rejected commands separately from discard, forbid missing post-checks and reordered results',()=>{
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...httpVectors().map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirmHttp(out,snap).length,40);
 assert.deepEqual(confirmHttp(out.replace('DISCARDED combined','REJECTED combined 01070061:3'),snap)[1],
  ['combined','MCPD_REJECTED','01070061:3']);
 for(const corrupt of [out.replace('UNCHANGED',''),out.replace('forward','combined'),out.replace('DISCARDED','COMMITTED'),
  out.replace('DISCARDED forward','DETAIL forward 9 ERROR'),out+'extra'])assert.throws(()=>confirmHttp(corrupt,snap));
});
