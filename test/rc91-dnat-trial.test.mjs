import {createHash} from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {dnatwordsVectors} from './rc91-dnatwords-vectors.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {dnatwordsScript,confirmDnatwords,dnatScript,confirmDnat,httpScript,confirmHttp} from './rc91-protocol-trial.mjs';

for(const [name,makeRows,makeScript,confirm,pin] of [
 ['dnat',dnatVectors,dnatScript,confirmDnat,'c800a3d51924721c15ace5073c635047b9f92a1d7c0ae0cbfc2d4a0ed5e33303'],
 ['dnatwords',dnatwordsVectors,dnatwordsScript,confirmDnatwords,'2fcdd8fcc9449e97197784dc77fd8ff199fbf969b65be4ae09b09d7768c41c7d']
])test(name+' only pinned listener translation controls reach the inspection wrapper',()=>{
 const count=name==='dnat'?48:30;
 assert.deepEqual(JSON.parse(request88(name+'-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_'+name+'_rc91',arguments:{}});
 assert.ok(isInspection(name+'91'));
 assert.ok(!isInspection(name+'91-commit'));
 assert.throws(()=>makeScript([]));
 assert.throws(()=>makeRows([]));
 const script=makeScript(),rows=makeRows();
 assert.equal(createHash('sha256').update(script).digest('hex'),pin);
 assert.equal(rows.length,count);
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
  assert.ok([5,6].includes(r.commands.length));
  assert.ok(r.commands.slice(4).every(c=>c.startsWith('modify ltm virtual /Common/'+(name==='dnat'?'qa_vip':'qa_store')+' ')));
 }
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 const out=['PTY '+snap,...rows.map(({id})=>'DISCARDED '+id),'UNCHANGED',''].join('\n');
 assert.equal(confirm(out,snap).length,count);
 assert.throws(()=>confirmHttp(out,snap));
 for(const bad of [out.replace('UNCHANGED',''),out.replace(rows[0].id,'other'),out.replace('DISCARDED','COMMITTED')])
  assert.throws(()=>confirm(bad,snap));
});
