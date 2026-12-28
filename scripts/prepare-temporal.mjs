// Build time only. The installed controller never downloads code or schemas.
import {asset,archiveHash,binary,sqlBinary,verifyBinary} from '../delivery/binary.mjs';
import {createHash} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,existsSync} from 'node:fs';
import {basename,dirname,join} from 'node:path';
import {execFileSync} from 'node:child_process';

if(!['linux','win32'].includes(process.platform)||process.arch!=='x64')throw Error('TEMPORAL_PLATFORM');
const dest=dirname(binary);
mkdirSync(dest,{recursive:true});
async function obtain(name,url,expected){
 const path=join(dest,name);
 let data;
 if(existsSync(path))data=readFileSync(path);
 else{
  const response=await fetch(url,{signal:AbortSignal.timeout(180000)});
  if(!response.ok)throw Error('Temporal Server download failed');
  data=new Uint8Array(await response.arrayBuffer());
 }
 if(createHash('sha256').update(data).digest('hex')!==expected)throw Error('Unexpected Temporal Server file: '+name);
 if(!existsSync(path))writeFileSync(path,data,{flag:'wx'});
 return path;
}
const source=await obtain(asset,'https://github.com/temporalio/temporal/releases/download/v1.33.0/'+asset,archiveHash);
await obtain('LICENSE','https://raw.githubusercontent.com/temporalio/temporal/v1.33.0/LICENSE',
 '6aab9afd99ceb1dcaf6a0d91386b46baef9bce17ae4006044e0f231e31430b69');
execFileSync('tar',['-xf',source,'-C',dest,basename(binary),basename(sqlBinary)],{windowsHide:true});
verifyBinary();
console.log('Verified Temporal Server and embedded SQL schemas 1.33.0 for '+process.platform);
