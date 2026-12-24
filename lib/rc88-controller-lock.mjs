// Cover gaps between the short SQLite transactions of an attended MCP call.
// flock is bound to the open directory description. It survives child exit
// and closes with this controller. It cannot fence a different VE client.
import {openSync,closeSync,constants as C,fstatSync,lstatSync,realpathSync} from 'node:fs';
import {dirname} from 'node:path';
import {spawnSync} from 'node:child_process';

const requireLock=ok=>{if(!ok)throw Error('Lab controller busy or interrupted. No device change attempted.')};

export async function withControllerLock(journal,work){
 requireLock(process.platform==='linux'&&realpathSync(journal)===journal);
 const dir=dirname(journal),file=lstatSync(journal,{bigint:true});
 const fd=openSync(dir,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
 try{
  const owner=fstatSync(fd,{bigint:true});
  const verify=()=>{
   const d=lstatSync(dir,{bigint:true}),f=lstatSync(journal,{bigint:true});
   requireLock(realpathSync(journal)===journal&&d.dev===owner.dev&&d.ino===owner.ino&&
    d.uid===BigInt(process.getuid())&&(d.mode&0o7777n)===0o700n&&
    f.dev===file.dev&&f.ino===file.ino&&f.uid===d.uid&&f.isFile()&&
    f.nlink===1n&&(f.mode&0o7777n)===0o600n);
  };
  verify();
  const lock=spawnSync('/usr/bin/flock',['-xn','-E','79','3'],{
   stdio:['ignore','ignore','ignore',fd],env:{},timeout:3000});
  if(!lock.error&&lock.status===79){
   throw Object.assign(Error('Lab controller busy or interrupted. No device change attempted.'),{code:'STUDIO_CONTROLLER_BUSY'});
  }
  requireLock(!lock.error&&lock.status===0);
  verify();
  const result=await work();
  try{verify()}catch{throw Error('Controller identity changed. Reconcile the operation before retrying.')}
  return result;
 }finally{closeSync(fd)}
}
