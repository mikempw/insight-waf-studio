// Run node --test test/qa106-sidecar.mjs. Use the real child IPC channel,
// lease, sidecar and signals with inert process stand-ins. No servers start.
import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {appendFileSync,existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {test} from 'node:test';
import {pathToFileURL} from 'node:url';

async function fixture(home,mode){
 const sidecar=pathToFileURL(resolve('delivery/sidecar.mjs')).href;
 process.chdir(home);
 const trace=event=>appendFileSync('trace',event+'\n');
 process.on('uncaughtExceptionMonitor',error=>trace(error.code??'error'));
 globalThis.component=async name=>{
  trace(name+' started');
  if(name==='postgres'&&mode==='initializing'){
   const disconnected=once(process,'disconnect');
   process.send({starting:true});
   await disconnected;
  }
  if(name==='server'&&mode.endsWith('race')){
   // Let the parent close the pipe while the startup turn is still running.
   // The next send sees process.connected=true until the next event tick.
   process.send({starting:true});
   const signal=new Int32Array(new SharedArrayBuffer(4)),deadline=Date.now()+3000;
   while(!existsSync('released')&&Date.now()<deadline)Atomics.wait(signal,0,0,5);
   assert.ok(existsSync('released'));
   if(mode==='failure-race')throw Error('Simulated startup failure');
  }
  let finish;
  const exited=new Promise(resolve=>finish=resolve);
  return {port:17000,exited,async close(){
   if(mode==='hangup'&&name==='server')process.kill(process.pid,'SIGHUP');
   await new Promise(resolve=>setImmediate(resolve));
   trace(name+' stopped');
   finish();
  }};
 };
 const substitute=source=>({shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(source)});
 registerHooks({resolve(name,context,next){
  if(context.parentURL===sidecar){
   if(name==='./postgres.mjs')return substitute("export const startPostgres=()=>globalThis.component('postgres')");
   if(name==='./temporal.mjs')return substitute("export const startTemporal=()=>globalThis.component('server')");
  }
  return next(name,context);
 }});
 // Model the real child's process handles keeping the event loop open.
 setInterval(()=>{},30000);
 await import(sidecar);
}

async function check(mode){
 const home=mkdtempSync(join(tmpdir(),'studio-guardian-'));
 const child=fork(new URL(import.meta.url),['fixture',home,mode],{
  execArgv:[],windowsHide:true,silent:true,timeout:7000,killSignal:'SIGKILL'
 });
 const closed=once(child,'exit');
 child.stdout.resume();child.stderr.resume();
 try{
  const first=await Promise.race([once(child,'message').then(([message])=>message),closed.then(()=>null)]);
  assert.deepEqual(first,mode.endsWith('race')||mode==='initializing'?{starting:true}:{port:17000});
  if(mode==='hangup')assert.ok(child.kill('SIGHUP'));
  else{
   const dropped=once(child,'disconnect');
   child.disconnect();
   await dropped;
   if(mode.endsWith('race'))writeFileSync(join(home,'released'),'go');
  }
  const [code,signal]=await closed;
  const expected=['postgres started'];
  if(mode!=='initializing')expected.push('server started');
  if(!['initializing','failure-race'].includes(mode))expected.push('server stopped');
  expected.push('postgres stopped');
  assert.deepEqual(readFileSync(join(home,'trace'),'utf8').trim().split('\n'),expected);
  assert.equal(signal,null);
  if(mode!=='race')assert.equal(code,['initializing','failure-race'].includes(mode)?1:0);
 }finally{
  if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');
  await closed;
  rmSync(home,{recursive:true,maxRetries:3});
 }
}

if(process.send&&process.argv[2]==='fixture'){
 await fixture(process.argv[3],process.argv[4]);
}else{
 test('disconnect after readiness closes the server and then its database',()=>check('normal'));
 test('disconnect during database startup prevents a subsequent server launch',()=>check('initializing'));
 test('parent disappearing during the ready notification still cleans up',()=>check('race'));
 test('parent disappearing during the failure notification still closes PostgreSQL',()=>check('failure-race'));
 test('repeated session hangup closes the server and then its database',{skip:process.platform==='win32'},
  ()=>check('hangup'));
}
