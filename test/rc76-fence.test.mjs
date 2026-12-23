import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,chmodSync,chownSync,rmSync,renameSync,
 linkSync,unlinkSync,symlinkSync} from 'node:fs';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {inspectFence} from '../lib/provider-fence.mjs';

const json='{"challenge":"synthetic"}';
const privileged={skip:process.platform!=='linux'||process.getuid()!==0};
function fixture(t){
 const dir=mkdtempSync('/run/insight-fence-test-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 chmodSync(dir,0o755);
 const path=dir+'/fence.json';
 writeFileSync(path,json);
 chmodSync(path,0o640);
 chownSync(path,0,65534);
 return {dir,path};
}
async function holder(t,path,mode='exclusive'){
 const child=spawn('python3',['-c',`
import os,sys,fcntl
f=open(sys.argv[1],'rb')
mode=sys.argv[2]
if mode=='unprivileged':
 os.setgroups([])
 os.setgid(65534)
 os.setuid(65534)
fcntl.flock(f,fcntl.LOCK_SH if mode=='shared' else fcntl.LOCK_EX)
print("ready",flush=True)
sys.stdin.read()
`,path,mode],{stdio:['pipe','pipe','inherit']});
 t.after(()=>child.kill());
 const ready=await Promise.race([once(child.stdout,'data'),once(child,'exit')]);
 assert.equal(String(ready[0]).trim(),'ready');
 return child;
}

test('no relative path, controller-supplied bytes or symlinks',()=>{
 for(const bad of ['fence.json',null,Buffer.from(json),'/dev/null','/proc/self/status']){
  assert.throws(()=>inspectFence(bad));
 }
});

test('a group reader can sample the root lock only until the owner exits',privileged,async t=>{
 const {path}=fixture(t);
 assert.throws(()=>inspectFence(path));
 const child=await holder(t,path);
 assert.deepEqual(inspectFence(path),Buffer.from(json));
 const url=new URL('../lib/provider-fence.mjs',import.meta.url).href;
 const result=spawnSync(process.execPath,['--input-type=module','-e',
  'import {inspectFence} from '+JSON.stringify(url)+';process.stdout.write(inspectFence(process.argv[1]))',path],
  {uid:65534,gid:65534,encoding:'utf8'});
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stdout,json);
 const exited=once(child,'exit');
 child.stdin.end();
 await exited;
 assert.throws(()=>inspectFence(path));
});
for(const mode of ['shared','unprivileged']){
 test('refuse '+mode+' lock',privileged,async t=>{
  const {path}=fixture(t);
  await holder(t,path,mode);
  assert.throws(()=>inspectFence(path));
 });
}

test('reject alias, replacement, insecure ownership and writable parent',privileged,async t=>{
 const {dir,path}=fixture(t);
 await holder(t,path);
 chmodSync(dir,0o777);
 assert.throws(()=>inspectFence(path));
 chmodSync(dir,0o755);
 chmodSync(path,0o644);
 assert.throws(()=>inspectFence(path));
 chmodSync(path,0o640);
 chownSync(path,65534,65534);
 assert.throws(()=>inspectFence(path));
 chownSync(path,0,65534);
 symlinkSync(path,path+'.alias');
 assert.throws(()=>inspectFence(path+'.alias'));
 linkSync(path,path+'.link');
 assert.throws(()=>inspectFence(path));
 unlinkSync(path+'.link');
 assert.deepEqual(inspectFence(path),Buffer.from(json));
 renameSync(path,path+'.old');
 writeFileSync(path,json,{mode:0o640});
 assert.throws(()=>inspectFence(path));
});

test('bound and validate compact JSON before returning the bytes',privileged,async t=>{
 const {path}=fixture(t);
 await holder(t,path);
 for(const bad of ['','[]','{','{"x":1,"x":2}',json+'\n',JSON.stringify({x:'x'.repeat(4089)})]){
  writeFileSync(path,bad);
  assert.throws(()=>inspectFence(path));
 }
 writeFileSync(path,JSON.stringify({x:'x'.repeat(4088)}));
 assert.equal(inspectFence(path).length,4096);
});
