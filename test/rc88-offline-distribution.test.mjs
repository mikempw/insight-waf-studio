import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:net';
import {get} from 'node:http';
import {offlineBundle} from '../scripts/rc88-offline-build.mjs';

test('offline distribution has no API routes, writable storage or device transport', {timeout:30000}, async t=>{
 const dir=mkdtempSync(join(tmpdir(),'studio-isolated-'));
 const file=join(dir,'studio.mjs'),bytes=offlineBundle();
 let child;
 t.after(async()=>{
  if(child&&child.exitCode===null&&child.signalCode===null){
   const done=once(child,'exit');
   child.kill();
   await done;
  }
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
 });
 assert.equal(bytes===offlineBundle(),true);
 assert.deepEqual([...bytes.matchAll(/from '([^']+)';/g)].map(x=>x[1]),['node:http','node:zlib','node:crypto']);
 writeFileSync(file,bytes.replace(/const expected="[a-f0-9]+"/,'const expected="changed"'));
 const bad=spawnSync(process.execPath,[file],{timeout:8000,encoding:'utf8'});
 assert.notEqual(bad.status,0);
 assert.match(bad.stderr,/integrity check/);
 writeFileSync(file,bytes);
 const reservation=createServer().listen(0,'127.0.0.1');
 await once(reservation,'listening');
 const {port}=reservation.address();
 await new Promise(done=>reservation.close(done));
 child=spawn(process.execPath,[file,String(port)],{cwd:dir,env:{...process.env,
  ALLOW_INACTIVE_CREATE:'yes',ALLOW_INACTIVE_UPDATE:'yes',INVENTORY:'invalid',ALLOW_NVD_SYNC:'yes'}});
 await once(child.stdout,'data',{signal:AbortSignal.timeout(8000)});
 const base='http://127.0.0.1:'+port;
 const page=await fetch(base);
 assert.equal(page.status,200);
 assert.match(page.headers.get('content-security-policy'),/connect-src 'none'/);
 assert.ok((await page.text()).includes('data-edition="offline"'));
 for(const path of ['/server.mjs','/.env','/private/operator.token','/local-recovery','/local-recovery/check','/api/state','/api/verify/compare','/app.mjs?x']){
  assert.equal((await fetch(base+path)).status,404);
 }
 for(const path of ['/','/api/session','/api/verify/inspect','/api/bigip/create-inactive','/api/stage']){
  assert.equal((await fetch(base+path,{method:'POST',body:'{}'})).status,405);
 }
 assert.equal((await fetch(base,{headers:{origin:'https://other.invalid'}})).status,403);
 const wrongHost=await new Promise((resolve,reject)=>get(base,{headers:{host:'other.invalid'}},r=>{
  r.resume();resolve(r.statusCode);
 }).on('error',reject));
 assert.equal(wrongHost,403);
 for(const worker of ['/offline-worker.js','/rc88-native-worker.js']){
  const response=await fetch(base+worker);
  assert.equal(response.status,200);
  assert.match(response.headers.get('content-security-policy'),/connect-src 'none'/);
  await response.arrayBuffer();
 }
});
