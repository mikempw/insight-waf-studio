// Build only. Extract the stable 17.12 engine, never install or execute npm wrapper scripts.
import {postgresRoot,verifyPostgres} from '../delivery/postgres.mjs';
import {createHash} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,existsSync,mkdtempSync,copyFileSync,renameSync,rmSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {execFileSync} from 'node:child_process';

if(!['linux','win32'].includes(process.platform)||process.arch!=='x64')throw Error('POSTGRES_PLATFORM');
const windows=process.platform==='win32';
const pkg=(windows?'windows':'linux')+'-x64';
const hash=windows?'BAbR0nRsyJZs/4wO7b5fyF3HsrhTevEo74zUr5nmFS+zX1s7MbrIOVSos0fGQoLNmpP1Ljj+Jik0B3JDz6xx9w==':
 '8N6O9R9fadbb8Fnab2DUwhjVr4zKck8+Z1kTuEKiMdPvlzySv1vVNZLCttsv3ErkIkDwvHq0eWBNi9kAmfrPcw==';
async function obtain(file,url,algorithm,expected){
 let bytes;
 if(file)bytes=readFileSync(file);
 else{
  const response=await fetch(url,{signal:AbortSignal.timeout(180000)});
  if(!response.ok)throw Error('POSTGRES_DOWNLOAD');
  bytes=new Uint8Array(await response.arrayBuffer());
 }
 if(createHash(algorithm).update(bytes).digest(algorithm==='sha512'?'base64':'hex')!==expected)throw Error('POSTGRES_INTEGRITY');
 return bytes;
}
if(!existsSync(postgresRoot)){
 mkdirSync(dirname(postgresRoot),{recursive:true});
 const stage=mkdtempSync(postgresRoot+'-');
 try{
  const archive=join(stage,'postgres.tgz'),dest=join(stage,'bundle');
  mkdirSync(dest);
  writeFileSync(archive,await obtain(process.argv[2],'https://registry.npmjs.org/@embedded-postgres/'+pkg+'/-/'+pkg+'-17.12.0-beta.19.tgz','sha512',hash));
  execFileSync('tar',['-xzf',archive,'-C',dest,'--strip-components=1','package/native','package/LICENSE.md'],{windowsHide:true});
  // Ship ordinary files so all libraries survive a Windows or Docker copy.
  if(!windows){
   const lib=join(dest,'native','lib');
   for(const name of ['libicudata','libicui18n','libicuuc'])copyFileSync(join(lib,name+'.so.60.2'),join(lib,name+'.so.60'));
   copyFileSync(join(lib,'libpq.so.5.17'),join(lib,'libpq.so.5'));
  }
  writeFileSync(join(dest,'COPYRIGHT'),await obtain(process.argv[3],'https://raw.githubusercontent.com/postgres/postgres/REL_17_12/COPYRIGHT',
   'sha256','3d6af92ff8a4c2cdf69afb1cf44edea727922f5cd0cf8b5f72b11cdecac8fdfd'));
  verifyPostgres(dest);
  renameSync(dest,postgresRoot);
 }finally{rmSync(stage,{recursive:true,force:true})}
}
verifyPostgres();
console.log('Verified PostgreSQL 17.12 for '+process.platform);
