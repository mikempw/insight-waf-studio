// The controller owns this private cluster. No PG* settings or ambient service.
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync,lstatSync,readdirSync,mkdtempSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawn,execFile} from 'node:child_process';
import {createServer} from 'node:net';
import {setTimeout as sleep} from 'node:timers/promises';
import {promisify} from 'node:util';
import {privatePaths,present,writePrivate} from '../lib/controller-store.mjs';

const windows=process.platform==='win32';
export const postgresRoot=fileURLToPath(new URL('../runtime/postgres',import.meta.url));
const bin=join(postgresRoot,'native','bin');
const executable=name=>join(bin,name+(windows?'.exe':''));
function tree(dir,hash=createHash('sha256'),path=''){
 for(const name of readdirSync(dir).sort()){
  const file=join(dir,name),stat=lstatSync(file);
  if(stat.isDirectory())tree(file,hash,path+name+'/');
  else{
   if(!stat.isFile()||stat.nlink!==1)throw Error('POSTGRES_BINARY');
   hash.update(path+name+'\0').update(createHash('sha256').update(readFileSync(file)).digest());
  }
 }
 return hash;
}

const user='studio_setup';
const host='127.0.0.1';
const controls=['PG_VERSION','pg_hba.conf','postgresql.conf','postgresql.auto.conf'];
const execute=promisify(execFile);
function options(cwd){
 const env=windows?{
  SystemRoot:process.env.SystemRoot,WINDIR:process.env.SystemRoot,TEMP:cwd,TMP:cwd,
  PATH:bin+';'+join(process.env.SystemRoot,'System32')
 }:{PATH:'/usr/bin:/bin',LD_LIBRARY_PATH:join(postgresRoot,'native','lib'),LC_ALL:'C',HOME:cwd};
 return {cwd,env:{...env,TZ:'UTC'},windowsHide:true};
}
function seal(dir){
 const data=join(dir,'data');
 // A cluster's system identifier is immutable across restarts and crash recovery.
 const control=readFileSync(join(data,'global','pg_control'));
 if(control.length!==8192)throw Error('POSTGRES_STORAGE');
 const hash=createHash('sha256').update(control.subarray(0,8)).update(readFileSync(join(dir,'owner.key')));
 for(const name of controls)hash.update(readFileSync(join(data,name))).update('\0');
 return hash.digest('hex');
}
async function initialize(home,root){
 const stage=mkdtempSync(join(home,'postgres-'));
 try{
  const data=join(stage,'data'),secret=join(stage,'owner.key');
  privatePaths(stage);
  writePrivate(secret,randomBytes(32).toString('hex')+'\n');
  await execute(executable('initdb'),['-D',data,'--username='+user,'--pwfile='+secret,
   '--auth-host=scram-sha-256','--auth-local=scram-sha-256','--encoding=UTF8',
   '--locale=C','--data-checksums','--no-instructions'],{...options(stage),timeout:60000});
  writeFileSync(join(data,'pg_hba.conf'),'host all all 127.0.0.1/32 scram-sha-256\n',{flush:true});
  writePrivate(join(stage,'identity'),seal(stage));
  renameSync(stage,root);
 }catch{
  rmSync(stage,{recursive:true,force:true,maxRetries:3});
  throw Error('POSTGRES_INITIALIZE');
 }
}
async function availablePort(){
 const server=createServer();
 await new Promise((resolve,reject)=>server.once('error',reject).listen(0,host,resolve));
 const {port}=server.address();
 await new Promise(resolve=>server.close(resolve));
 return port;
}
export async function startPostgres(home){
 verifyPostgres();
 privatePaths(home);
 const root=join(home,'postgres'),data=join(root,'data');
 if(!present(root))await initialize(home,root);
 privatePaths(root,['owner.key','identity']);
 privatePaths(data,controls);
 const password=readFileSync(join(root,'owner.key'),'utf8').trim();
 if(!/^[0-9a-f]{64}$/.test(password)||readFileSync(join(root,'identity'),'utf8')!==seal(root))
  throw Error('POSTGRES_STORAGE');
 const port=await availablePort();
 const child=spawn(executable('postgres'),['-D',data,'-h',host,'-p',String(port),'-k','',
  '-c','fsync=on','-c','full_page_writes=on','-c','synchronous_commit=on',
  '-c','password_encryption=scram-sha-256','-c','logging_collector=off','-c','log_min_error_statement=panic'],
  {...options(root),stdio:'ignore'});
 let stopped=false,closing,fallback;
 const exited=new Promise(resolve=>{
  const end=()=>{stopped=true;clearTimeout(fallback);process.off('disconnect',onDisconnect);resolve()};
  child.once('error',end);
  child.once('exit',end);
 });
 function status(){
  try{
   const lines=readFileSync(join(data,'postmaster.pid'),'utf8').split(/\r?\n/);
   if(child.pid&&Number(lines[0])===child.pid&&Number(lines[3])===port)return lines[7]?.trim()||'starting';
  }catch{}
 }
 async function shutdown(){
  clearTimeout(fallback);
  process.off('disconnect',onDisconnect);
  if(stopped)return;
  // Never ask pg_ctl to stop another process if an existing cluster refused us.
  if(status()){
   try{
    await execute(executable('pg_ctl'),['-D',data,'-m','fast','-w','-t','8','stop'],{...options(root),timeout:10000});
   }catch{}
  }
  async function waitForExit(){
   let timer;
   try{await Promise.race([exited,new Promise(resolve=>{timer=setTimeout(resolve,1000)})])}
   finally{clearTimeout(timer)}
  }
  if(!stopped)await waitForExit();
  if(!stopped){
   child.kill('SIGKILL');
   await waitForExit();
   throw Error('POSTGRES_FORCED_STOP');
  }
 }
 function close(){return closing??=shutdown()}
 // Allow the sidecar to close Temporal first. Also handle a disconnect during initdb.
 function onDisconnect(){fallback=setTimeout(()=>close().catch(()=>{}),20000)}
 if(process.send){
  if(process.connected)process.once('disconnect',onDisconnect);
  else onDisconnect();
 }
 const deadline=Date.now()+30000;
 while(!stopped&&!closing&&Date.now()<deadline){
  if(status()==='ready')return {port,user,password,close,exited};
  await sleep(50);
 }
 await close();
 throw Error('POSTGRES_START');
}
export function verifyPostgres(root=postgresRoot){
 const native=join(root,'native');
 if(!['linux','win32'].includes(process.platform)||process.arch!=='x64'||
    !lstatSync(root).isDirectory()||!lstatSync(native).isDirectory()||
    tree(native).digest('hex')!==(windows?'2bc9c342141e07fb90f2380d33d9be64e2dce9723271de9d38187ce538958701':
     '0ff0f18eac11e93a8a93d4c16c65665cad1fe523692a23c75cb9053818995af3'))
  throw Error('POSTGRES_BINARY');
}
