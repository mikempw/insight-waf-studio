// Test process only. Start the extracted app with isolated controller storage.
// Never redirect just HOME: controller-store uses the operating system identity.
import os from 'node:os';
import {syncBuiltinESMExports} from 'node:module';
import {resolve,join,basename} from 'node:path';
import {pathToFileURL} from 'node:url';
import {existsSync,mkdtempSync,readFileSync,realpathSync,rmSync} from 'node:fs';
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {fork} from 'node:child_process';
import {once} from 'node:events';

const port=Number(process.argv[2]);
assert.ok(process.argv.length===3&&Number.isInteger(port)&&port>=18000&&port<=60000);
assert.equal(JSON.parse(readFileSync('package.json')).version,'1.0.6');
assert.ok(!process.stdin.isTTY&&!process.stdout.isTTY);
const {privatePaths}=await import(pathToFileURL(resolve('lib/controller-store.mjs'))+'?qa-storage');
process.umask(0o077);
if(!process.send){
 const parent=mkdtempSync(join(realpathSync(os.tmpdir()),'studio-ui106-'));
 const home=join(parent,'private');
 privatePaths(home,[],true);
 const child=fork(new URL(import.meta.url),[String(port)],{execArgv:[],windowsHide:true});
 const done=once(child,'exit');
 child.send(home);
 const [code]=await done;
 assert.equal(code,0,'Fixture stopped unexpectedly. Preserve the private journal for diagnosis.');
 assert.ok(!existsSync(join(home,'.insight-studio-live')));
 assert.ok(!existsSync(join(home,'.insight-studio-controller','delivery','postgres','data','postmaster.pid')));
 assert.equal(realpathSync(parent),parent);
 assert.ok(basename(parent).startsWith('studio-ui106-'));
 rmSync(parent,{recursive:true,maxRetries:4});
 process.exit(0);
}
const [home]=await once(process,'message');
privatePaths(home);
const user={...os.userInfo(),homedir:home};
os.userInfo=()=>({...user});
os.homedir=()=>home;
syncBuiltinESMExports();
for(const key of Object.keys(process.env)){
 if(!/^(PATH|SystemRoot|WINDIR|COMSPEC|TEMP|TMP|TMPDIR|LANG|PATHEXT)$/i.test(key))delete process.env[key];
}
Object.assign(process.env,{HOME:home,USERPROFILE:home,PORT:String(port)});
const {controllerDir,enrollmentDir}=await import(pathToFileURL(resolve('lib/controller-store.mjs')));
assert.equal(controllerDir,join(home,'.insight-studio-controller'));
assert.equal(enrollmentDir,join(home,'.insight-studio-live'));
assert.ok(!existsSync(controllerDir)&&!existsSync(enrollmentDir));
await import(pathToFileURL(resolve('studio.mjs')));
const input=createInterface({input:process.stdin});
input.on('line',line=>{if(line==='STOP')input.close()});
input.once('close',()=>process.emit('SIGTERM'));
