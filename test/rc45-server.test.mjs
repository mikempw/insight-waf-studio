import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {closeSync,fsyncSync,mkdtempSync,openSync,writeFileSync,rmSync} from 'node:fs';
import {defaults,compile} from '../public/policy.mjs';

async function launch(t,demo){
 const dir=mkdtempSync(tmpdir()+'/rc45-');
 let child;
 t.after(async()=>{
   // Close SQLite handles before Windows removes the test directory.
   if(child?.pid&&child.exitCode===null&&child.signalCode===null){
     const exited=once(child,'exit');
     child.kill();
     await exited;
   }
   rmSync(dir,{recursive:true,force:true,maxRetries:3});
 });
 const probe=createServer().listen(0,'127.0.0.1');
 await once(probe,'listening');
 const port=probe.address().port;
 await new Promise(ok=>probe.close(ok));
 const operator=randomBytes(32).toString('hex');
 writeFileSync(dir+'/operator',operator);
 writeFileSync(dir+'/targets',JSON.stringify([{id:'one',host:'device.invalid',site:'qa',ca:'missing',tokenFile:'missing'}]));
 child=spawn(process.execPath,['server.mjs'],{stdio:['ignore','pipe','inherit'],env:{
   PORT:String(port),BIND:'127.0.0.1',TOKEN_FILE:dir+'/operator',STUDIO_DATA:dir,
   INVENTORY:demo?'':dir+'/targets',ALLOW_STAGE:'yes',ALLOW_WORKSPACE_STAGE:'yes',
   ALLOW_INACTIVE_CREATE:'yes',ALLOW_INACTIVE_UPDATE:'yes',REQUIRE_SANDBOX_PASS:'no'
 }});
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Server exited')})]);
 let session;
 async function post(path,payload={},status=200){
   const response=await fetch('http://127.0.0.1:'+port+'/api/'+path,{
     method:'POST',headers:{'Content-Type':'application/json',...(session?
       {'X-Studio-Session':session}:{Authorization:'Bearer '+operator})},body:JSON.stringify(payload)});
   const result=await response.json();
   assert.equal(response.status,status,path+' '+result.error);
   return result;
 }
 session=(await post('session')).session;
 return Object.assign(post,{origin:'http://127.0.0.1:'+port,dir});
}

// Native Windows Node can refuse directory sync. Probe the test filesystem
// independently so an unexpected write failure still fails the test.
function syncDenied(dir){
 if(process.platform!=='win32')return false;
 const fd=openSync(dir,'r');
 try{fsyncSync(fd);return false}
 catch(e){
   if(e.code==='EPERM'&&e.syscall==='fsync')return true;
   throw e;
 }finally{closeSync(fd)}
}

test('only the two offline workers receive WebAssembly compilation permission and neither can connect',async t=>{
 const {origin}=await launch(t,true);
 for(const path of ['/offline-worker.js','/rc88-native-worker.js','/','/verification.mjs','/rc88-native.mjs']){
  const response=await fetch(origin+path);
  assert.equal(response.status,200);
  await response.arrayBuffer();
  const policy=response.headers.get('content-security-policy');
  assert.ok(policy);
  if(path.endsWith('-worker.js'))
   assert.equal(policy,"default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src 'none'");
  else assert.doesNotMatch(policy,/unsafe-eval/);
 }
});

for(const demo of [false,true])test('legacy writes stay blocked with admin flags and '+(demo?'simulated':'configured')+' inventory',async t=>{
 const post=await launch(t,demo);
 const state=await post('state');
 assert.equal(state.identity.role,'admin');
 assert.equal(state.allowCreate,false);
 assert.equal(state.allowUpdate,false);
 assert.equal(state.previewCreate,true);
 assert.equal(state.previewUpdate,true);
 assert.equal(state.enabled,demo);
 assert.equal(state.workEnabled,demo);
 assert.equal(state.requireTest,!demo);
 assert.match(state.writeHold,/disabled.*MCPD.*rollback/);
 const payload={id:'one',ids:['one'],ticket:'forged',confirm:'example',demo:true,
   native_verified:true,rollback_gate:{verified:true},approved:true};
 const blocked=['bigip/create-inactive','bigip/update-inactive'];
 if(!demo)blocked.push('stage','work-stage');
 for(const op of blocked)assert.equal((await post(op,payload,400)).error,state.writeHold);
 const log=await post('audit/report',{status:'denied'});
 assert.deepEqual(log.items.map(e=>e.op).sort(),blocked.sort());
 for(const op of ['create-preview','update-preview','history','checkpoint']){
   const incomplete=await post('bigip/'+op,{id:'one'},400);
   assert.match(incomplete.error,/Invalid fields/);
   const args=op==='create-preview'?{raw:'{}'}:op==='update-preview'?{policy:'example',version:'revision'}:{policy:'example'};
   const result=await post('bigip/'+op,{id:'one',...args},400);
   assert.match(result.error,/Device no longer saved/);
 }
 if(demo){
   const raw=JSON.stringify(compile(defaults())),ids=['lab-1'];
   const plan=await post('work-plan',{raw,ids});
   assert.equal(plan.demo,true);
   const body={raw,ids,ticket:plan.ticket,confirm:plan.name};
   if(syncDenied(post.dir)){
     assert.match((await post('work-stage',body,503)).error,/Storage failure/);
     assert.match((await post('work-stage',body,503)).error,/storage requires attention/);
     assert.equal((await fetch(post.origin+'/healthz')).status,503);
     assert.equal((await fetch(post.origin+'/readyz')).status,200);
     return;
   }
   const result=await post('work-stage',body);
   assert.deepEqual(result.results,[{device:'lab-1',status:'Simulated'}]);
   assert.match((await post('work-stage',body,400)).error,/Review the plan/);
 }
});
