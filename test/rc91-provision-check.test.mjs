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

test('recorded paired provisioning cannot establish a commit, license or recovery',async()=>{
 const {recordedModuleChecks}=await import('../scripts/rc91-provision-audit.mjs');
 const {verifyProvisionResult}=await import('./rc91-provision-check.mjs');
 const r=recordedModuleChecks();
 assert.equal(r.reports.length,2);
 for(const p of r.reports){
  assert.equal(p.rows.filter(([,level])=>level==='nominal').length,92);
  assert.equal(p.rows.filter(([,level])=>level==='none').length,8);
 }
 for(const key of ['licenseVerified','provisioned','deviceWritesEnabled','rollbackVerified','deploymentEnabled'])
  assert.throws(()=>verifyProvisionResult({...r,[key]:true}));
 for(const edit of [
  a=>a.reports.reverse(),a=>a.reports[0].rows.pop(),
  a=>a.reports[1].rows[0][2]='PASS',a=>a.reports[0].rows[0][0]='ltm',
  a=>a.reports[1].script='0'.repeat(64),a=>a.reports[0].words.push('unknown'),
  a=>a.checkpoint.comparison='DRIFT',a=>a.profiles[1].saved.matched=false
 ]){
  const copy=structuredClone(r);
  edit(copy);
  assert.throws(()=>verifyProvisionResult(copy));
 }
});

test('capacity diagnostics only compare the three refused groups inside discarded batches',async()=>{
 const {capacityScript}=await import('./rc91-provision-check.mjs');
 assert.ok(isInspection('capacitycheck91'));
 assert.equal(JSON.parse(request88('capacitycheck-rc91').trim().split('\n').at(-1)).params.name,'bigip_lab_capacitycheck_rc91');
 assert.throws(()=>capacityScript('asm,ltm','args'));
 for(const [modules,n] of [['asm,ltm',6],['apm,ltm',12]]){
  const script=capacityScript(modules);
  assert.equal(script.match(/^try_batch /gm).length,n);
  assert.equal(script.match(/modify sys provision apm level none/g)?.length??0,n===6?0:6);
  assert.doesNotMatch(script,/save sys|load sys|reboot|restart|submit cli transaction(?! validate-only)/);
  assert.match(script,/delete cli transaction/);
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
  const raw='PTY x\nWORDS best\n'+Array.from({length:n},(_,i)=>i+(i?' CLEAN':' REJECTED 01071008:3 MEMORY')).join('\n')+'\nUNCHANGED\n';
  assert.equal(confirmProvision(raw,{modules,snapshot:'x'},true).rows[0][2],'01071008:3 MEMORY');
  assert.throws(()=>confirmProvision(raw.replace('1008','1009'),{modules,snapshot:'x'},true));
 }
});

test('minimum resources and a staged APM removal failed on the same three groups',async()=>{
 const {recordedCapacity}=await import('../scripts/rc91-provision-audit.mjs');
 const {verifyProvisionResult}=await import('./rc91-provision-check.mjs');
 const result=recordedCapacity(),[asm,apm]=result.reports;
 assert.equal(asm.rows.length,6);
 assert.ok(asm.rows.every(r=>r[2]==='VALIDATED_DISCARDED'));
 assert.equal(apm.rows.length,12);
 assert.ok(apm.rows.every(r=>r[2]==='01071008:3'));
 assert.throws(()=>verifyProvisionResult(result));
 assert.equal(result.licenseVerified,false);
 assert.equal(result.provisioned,false);
 assert.equal(result.unchanged,true);
});
