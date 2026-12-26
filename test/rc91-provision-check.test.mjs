import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {requests,provisionScript,confirmProvision} from './rc91-provision-check.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';

test('closed controller scope stages only absent modules under validate-only and explicit discard',()=>{
 assert.deepEqual(JSON.parse(request88('provisioncheck-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_provisioncheck_rc91',arguments:{}});
 assert.ok(isInspection('provisioncheck91'));
 assert.throws(()=>provisionScript('asm,ltm,gtm'));
 assert.throws(()=>provisionScript('asm,ltm','extra'));
 for(const mod of ['asm,ltm','apm,ltm']){
  const script=provisionScript(mod),groups=requests(mod);
  assert.equal(groups.length,92);
  assert.equal(new Set(groups.map(g=>g.join('+'))).size,92);
  assert.ok(groups.every(g=>g.length<=3&&g.every(k=>!mod.split(',').includes(k))));
  assert.equal(script.match(/^try_batch /gm).length,100);
  assert.doesNotMatch(script,/modify sys provision (ltm|ilx)|save sys|load sys|reboot|restart|submit cli transaction(?! validate-only)/);
  assert.match(script,/delete cli transaction/);
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
 }
});
test('never promote missing, ambiguous, stale or mixed validation results',()=>{
 const binding={modules:'asm,ltm',snapshot:'sample'};
 const raw='PTY sample\nWORDS afm,apm,best,gtm\n'+Array.from({length:100},(_,i)=>i+' '+(i===2?'REJECTED 01020304:3':i===6?'INCONCLUSIVE':'CLEAN')).join('\n')+'\nUNCHANGED\n';
 const {rows}=confirmProvision(raw,binding);
 assert.deepEqual(rows[0],['afm','nominal','VALIDATED_DISCARDED']);
 assert.deepEqual(rows[1],['afm','none','VALIDATED_DISCARDED']);
 assert.equal(rows[2][2],'01020304:3');
 assert.equal(rows[6][2],'UNCONFIRMED');
 for(const bad of [raw.trim(),raw+'extra',raw.replace('99 CLEAN','98 CLEAN'),raw.replace('sample','other'),raw.replace('best','other'),raw.replace('INCONCLUSIVE','PASS'),raw.replace(':3',':4')])
  assert.throws(()=>confirmProvision(bad,binding));
});

test('both checkpoint comparisons can use the same key and all exit paths erase it',async()=>{
 const {withCheckpointKey}=await import('./rc91-recovery.mjs');
 for(const failure of [false,true]){
  const key=Buffer.alloc(32,7);
  const job=withCheckpointKey(key,async()=>{
   assert.equal(key[0],7);
   await new Promise(resolve=>setImmediate(resolve));
   assert.deepEqual(key,Buffer.alloc(32,7));
   if(failure)throw Error('incomplete');
   return 2;
  });
  if(failure)await assert.rejects(job,/incomplete/);
  else assert.equal(await job,2);
  assert.deepEqual(key,Buffer.alloc(32));
 }
});
