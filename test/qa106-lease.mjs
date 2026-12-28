// From an extracted 1.06 operator: node --test /absolute/path/to/test/qa106-lease.mjs
// Simulate an asynchronous fork failure. No sidecar, enrollment or network.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import {EventEmitter} from 'node:events';
import {mkdtempSync,readFileSync,realpathSync,rmSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {pathToFileURL} from 'node:url';

const file=path=>pathToFileURL(resolve(path)).href;
test('a failed guardian fork immediately releases the controller lease',async()=>{
 assert.equal(JSON.parse(readFileSync('package.json','utf8')).version,'1.0.6');
 const {privatePaths}=await import(file('lib/controller-store.mjs'));
 const {startService}=await import(file('delivery/service.mjs'));
 const parent=mkdtempSync(join(realpathSync.native(tmpdir()),'studio-lease106-'));
 const home=join(parent,'delivery');
 const fork=cp.fork,exec=DatabaseSync.prototype.exec,handles=new Set();
 let attempts=0;
 try{
  privatePaths(home,[],true);
  // Keep the real connections alive. GC must not release a leaked lock
  // before the next connection tries to acquire it.
  DatabaseSync.prototype.exec=function(...args){
   handles.add(this);
   return exec.apply(this,args);
  };
  cp.fork=(script,args,options)=>{
   assert.equal(script.href,file('delivery/sidecar.mjs'));
   assert.equal(options.cwd,home);
   attempts++;
   const child=new EventEmitter();
   // Failed spawn emits error without exit, unlike a child that started.
   queueMicrotask(()=>child.emit('error',Object.assign(Error('spawn EAGAIN'),{code:'EAGAIN'})));
   return child;
  };
  syncBuiltinESMExports();
  await assert.rejects(startService({home,readStage:()=>null}),/EAGAIN|DELIVERY_SHUTDOWN/);
  assert.equal(attempts,1);
  DatabaseSync.prototype.exec=exec;
  const next=new DatabaseSync(join(home,'owner.sqlite'));
  try{next.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE; ROLLBACK')}
  finally{next.close()}
  assert.equal(handles.size,2);
  for(const db of handles)assert.equal(db.isOpen,false);
 }finally{
  cp.fork=fork;
  syncBuiltinESMExports();
  DatabaseSync.prototype.exec=exec;
  for(const db of handles)if(db.isOpen)db.close();
  if(realpathSync.native(parent)===parent)rmSync(parent,{recursive:true,maxRetries:4});
 }
});
