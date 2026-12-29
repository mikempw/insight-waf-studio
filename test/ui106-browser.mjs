// WSL2 lab supervisor only. Pipe one temporary operator credential directly
// to the Windows UI driver. Never pass arguments to a shell or log child data.
import {execFileSync,spawn} from 'node:child_process';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {existsSync} from 'node:fs';

const stages=new Set(['setup','sign-in','initial-status','build','offline','review',
 'deploy','rollback','restored-status','logout']);
const python='/mnt/c/Python312/python.exe';
const timeout=240000;
const fixtures=new Set(['node','cache','resolver','app','dos','linked','filter','bot']);

function prepare(){
 const env={WSL_INTEROP:process.env.WSL_INTEROP};
 const run=(exe,args)=>execFileSync(exe,args,{env,encoding:'utf8',timeout:5000,
  stdio:['ignore','pipe','ignore'],maxBuffer:4096}).trim();
 const temp=run(python,['-ISB','-c','import os; print(os.environ["TEMP"])']);
 const deps=join(run('/usr/bin/wslpath',['-u',temp]),'studio-rc91-baseline-chrome');
 const source=fileURLToPath(new URL('./ui-live106.py',import.meta.url));
 if(!existsSync(join(deps,'playwright','sync_api','__init__.py'))||!existsSync(source))throw Error();
 return {script:run('/usr/bin/wslpath',['-w',source]),
  env:{...env,WSLENV:'PYTHONPATH/p',PYTHONPATH:deps}};
}

export async function launchBrowser(port,token,fixture='node'){
 if(process.platform!=='linux'||![2,3].includes(arguments.length)||!fixtures.has(fixture)||
   !Number.isSafeInteger(port)||port<19601||port>19606||
   typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))throw Error('BROWSER_INPUT');
 let launch;
 try{launch=prepare()}catch{throw Error('BROWSER_PREFLIGHT')}
 return new Promise((resolve,reject)=>{
  let child;
  try{
   child=spawn(python,['-sBP',launch.script],{cwd:dirname(python),env:launch.env,
    stdio:['pipe','ignore','pipe'],windowsHide:true});
  }catch{return reject(Error('BROWSER_LAUNCH'))}
  let pipeError=false,diagnostic='';
  const timer=setTimeout(()=>{
   reject(Error('BROWSER_TIMEOUT'));
   child.stdin.destroy();child.stderr.destroy();
   child.kill('SIGKILL');
  },timeout);
  child.on('error',()=>{clearTimeout(timer);reject(Error('BROWSER_LAUNCH'))});
  child.stdin.on('error',()=>{pipeError=true});
  child.stderr.on('error',()=>{pipeError=true});
  child.stderr.on('data',chunk=>{diagnostic=(diagnostic+chunk.toString()).slice(-256)});
  child.once('close',(code,signal)=>{
   clearTimeout(timer);
   if(code===0&&!signal&&!pipeError)return resolve();
   const stage=/^Browser trial stopped at ([a-z-]+)$/m.exec(diagnostic)?.[1];
   const reason=stages.has(stage)?stage.toUpperCase().replaceAll('-','_'):'UNCONFIRMED';
   reject(Error('BROWSER_'+reason));
  });
  child.stdin.end(JSON.stringify(fixture==='node'?{port,token}:{port,token,fixture})+'\n');
 });
}
