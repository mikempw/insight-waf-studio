import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,renameSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';

test('attended Studio holds the Linux directory across waits, errors and competing processes',
 {skip:process.platform!=='linux'},async t=>{
 const d=mkdtempSync(tmpdir()+'/studio-owner-'),path=d+'/journal';
 t.after(()=>rmSync(d,{recursive:true,force:true}));
 writeFileSync(path,'fixture',{mode:0o600});
 const attempt=()=>spawnSync('/usr/bin/flock',['-xn',d,'/usr/bin/true']).status;
 assert.equal(attempt(),0);
 await assert.rejects(withControllerLock(path,async()=>{
  assert.equal(attempt(),1);
  await assert.rejects(withControllerLock(path,()=>assert.fail()),{code:'STUDIO_CONTROLLER_BUSY'});
  assert.equal(attempt(),1);
  throw Error('interrupted');
 }),/interrupted/);
 assert.equal(attempt(),0);
 assert.equal(await withControllerLock(path,()=>42),42);
 await assert.rejects(withControllerLock(path,()=>{
  renameSync(path,path+'.old');
  writeFileSync(path,'replacement',{mode:0o600});
 }),/Reconcile/);
 chmodSync(path,0o644);
 await assert.rejects(withControllerLock(path,()=>assert.fail()),/busy/);
 assert.equal(attempt(),0);
});
