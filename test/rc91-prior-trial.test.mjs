import assert from 'node:assert/strict';
import test from 'node:test';
import {spawnSync} from 'node:child_process';
import {priorScript,confirmPrior,checkPriorReceipt} from './rc91-prior-trial.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';

test('prior tool has no caller arguments and never stages provisioning or LDAP',()=>{
 const rpc=request88('prior-rc91').trimEnd().split('\n').map(s=>JSON.parse(s)).at(-1);
 assert.deepEqual(rpc.params,{name:'bigip_lab_prior_rc91',arguments:{}});
 for(const p of ['asm,ltm','apm,ltm']){
  const script=priorScript(p);
  assert.ok(script.includes('[ "$levels" = '+p+' ]'));
  assert.equal(script.match(/^interactive_check /gm).length,9);
  assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
  assert.equal(script.match(/^after=\$\(presence\)/gm).length,9);
  assert.doesNotMatch(script,/modify sys provision|modify apm|save sys|load sys|ldap/i);
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 }
 for(const p of ['ltm','asm,ltm,sslo','apm,ltm\n','asm,ltm;exit'])assert.throws(()=>priorScript(p));
 assert.throws(()=>priorScript('asm,ltm','new'));
});
test('every forward, standalone inverse and combined batch must be clean and discarded',()=>{
 const snap='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(c=>c.repeat(64)).join(' ');
 const output=['PTY '+snap,'SHAPE EMPTY ABSENT NONEMPTY ABSENT',
  ...['ntp','analytics','schedule'].flatMap(s=>['CLEAN','CLEAN','CLEAN','DISCARDED '+s]),'UNCHANGED',''].join('\n');
 assert.deepEqual(confirmPrior(output,snap),{ntp:'EMPTY',analytics:'ABSENT',schedule:'NONEMPTY',sslo:'ABSENT'});
 for(const [i] of output.split('\n').entries())
  assert.throws(()=>confirmPrior(output.split('\n').filter((_,k)=>k!==i).join('\n'),snap));
 for(const mutation of ['prior','DISCARDED','UNVERIFIED',''])assert.throws(()=>confirmPrior(output.replace('CLEAN',mutation),snap));
 assert.throws(()=>confirmPrior(output+'extra',snap));
 assert.throws(()=>confirmPrior(output.replace('EMPTY','OTHER'),snap));
 assert.throws(()=>checkPriorReceipt({}));
});
