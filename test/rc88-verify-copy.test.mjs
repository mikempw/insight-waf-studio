// Exercise the actual CLI and FD 3 with synthetic saved files. The preload is
// confined to the test child and gives it a disposable home, never a live path.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmodSync,linkSync,mkdirSync,mkdtempSync,renameSync,rmSync,symlinkSync,unlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {filenames,sha,sealSaved,writePrivate} from '../lib/rc88-saved-config.mjs';

const owner={skip:process.platform!=='linux'||process.getuid()===0};
function setup(t){
 const homedir=mkdtempSync(join(tmpdir(),'studio-verify-copy-'));
 const key=randomBytes(32);
 t.after(()=>{key.fill(0);rmSync(homedir,{recursive:true,force:true})});
 const id=randomUUID(),dir=join(homedir,'.local/state/insight-studio/saved-'+id);
 mkdirSync(dir,{recursive:true,mode:0o700});
 const base={schema:1,id,inventory:sha('inventory'),incident:sha('history'),state:sha('devices')};
 const files=[];
 for(const slot of [0,1])for(const name of filenames){
  const data=Buffer.from('synthetic private configuration '+slot+name);
  const blob=sealSaved(data,key,{...base,slot,name});
  writePrivate(join(dir,slot+'-'+name+'.enc'),blob);
  files.push({size:data.length,sha256:sha(data),encrypted:sha(blob)});
 }
 const manifest=Buffer.from(JSON.stringify({...base,files}));
 const pin=sha(manifest);
 writePrivate(join(dir,'manifest.json'),manifest);
 const preload='import os from "node:os";import {syncBuiltinESMExports} from "node:module";'+
  'const user=os.userInfo();os.userInfo=()=>({...user,homedir:'+JSON.stringify(homedir)+'});syncBuiltinESMExports();';
 function run(expected,{requested=id,digest=pin,bytes=key,extra=[]}={}){
  const result=spawnSync('/bin/bash',['-c','cat | "$@" 3<&0 </dev/null','fixture',process.execPath,
   '--import=data:text/javascript;base64,'+Buffer.from(preload).toString('base64'),
   'scripts/rc88-requalify.mjs','verify-copy',requested,digest,...extra],
   {input:bytes,timeout:10000,env:{}});
  assert.equal(result.status,expected);
  assert.doesNotMatch(result.stderr.toString(),/private|synthetic|[0-9a-f]{64}|sqlite|saved-/);
  if(expected===2){
   assert.equal(result.stdout.length,0);
   assert.match(result.stderr.toString(),/^HOLD\./);
  }else{
   assert.deepEqual(JSON.parse(result.stdout),{status:'HOLD',savedFiles:4,byteRestoreChecked:true,
    completeApplianceBackup:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false});
  }
 }
 return {run,dir,id};
}

test('verify-copy binds the requested ID even when the key, manifest pin and all four files still match',owner,t=>{
 const {run,dir,id}=setup(t);
 run(1);
 const requested=randomUUID();
 const moved=dir.slice(0,-id.length)+requested;
 renameSync(dir,moved);
 run(2,{requested});
 renameSync(moved,dir);
 run(1);
});

test('verify-copy rejects missing custody, broadened access, file aliases and extra authority claims',owner,t=>{
 const {run,dir}=setup(t);
 for(const options of [{bytes:randomBytes(32)},{bytes:Buffer.alloc(32)},{bytes:randomBytes(33)},
  {digest:sha('other')},{requested:'../alternate'},{extra:['--approve']}]){
  run(2,options);
 }
 chmodSync(dir,0o750);
 run(2);
 chmodSync(dir,0o700);
 const file=join(dir,'1-bigip_base.conf.enc');
 chmodSync(file,0o640);
 run(2);
 chmodSync(file,0o600);
 linkSync(file,file+'.alias');
 run(2);
 unlinkSync(file+'.alias');
 renameSync(file,file+'.moved');
 symlinkSync(file+'.moved',file);
 run(2);
 unlinkSync(file);
 run(2);
 renameSync(file+'.moved',file);
 run(1);
});
