// Offline Linux/WSL only. Restore into a fresh, isolated file for review.
// Never replace a controller journal or take over an existing reservation.
import {DatabaseSync,backup} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {dirname,join,resolve} from 'node:path';
import {closeSync,constants,copyFileSync,createReadStream,fsyncSync,linkSync,
 lstatSync,mkdtempSync,openSync,realpathSync,rmSync,unlinkSync} from 'node:fs';

import {inspectJournal} from '../lib/journal-integrity.mjs';

function check(ok){if(!ok)throw Error('Journal recovery check failed')}
function privatePath(path,folder=false){
 check(resolve(path)===path&&realpathSync(path)===path);
 const stat=lstatSync(path);
 check(stat.uid===process.getuid()&&(stat.mode&0o7777)===(folder?0o700:0o600));
 check(folder?stat.isDirectory():stat.isFile()&&stat.nlink===1);
}
function absent(path){
 try{lstatSync(path)}catch(e){if(e.code==='ENOENT')return;throw e}
 throw Error('Existing path');
}
function clean(path){
 for(const suffix of ['-wal','-shm','-journal'])absent(path+suffix);
}
function sync(path){
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{fsyncSync(fd)}finally{closeSync(fd)}
}
async function sha(path){
 const hash=createHash('sha256');
 for await(const chunk of createReadStream(path,{flags:constants.O_RDONLY|constants.O_NOFOLLOW}))hash.update(chunk);
 return hash.digest('hex');
}
function inspect(db){
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
 return inspectJournal(db,{includeRecovery:true});
}
async function recover([mode,source,destination,expected,...extra]){
 check(process.platform==='linux'&&!extra.length&&
  (mode==='backup'&&expected===undefined||mode==='restore'&&typeof expected==='string'&&/^[a-f0-9]{64}$/.test(expected)));
 process.umask(0o077);
 const parent=dirname(destination);
 privatePath(parent,true);privatePath(dirname(source),true);privatePath(source);
 check(resolve(destination)===destination);
 absent(destination);clean(destination);clean(source);
 const stage=mkdtempSync(join(parent,'.journal-recovery-'));
 const temp=join(stage,'checked.sqlite');
 try{
  let summary;
  if(mode==='backup'){
   const db=new DatabaseSync(source,{readOnly:true});
   try{
    summary=inspect(db);
    await backup(db,temp);
   }finally{db.close()}
  }else{
   copyFileSync(source,temp,constants.COPYFILE_EXCL);
  }
  privatePath(temp);clean(temp);
  const digest=await sha(temp);
  if(mode==='restore')check(digest===expected);
  const staged=new DatabaseSync(temp,{readOnly:true});
  try{
   const checked=inspect(staged);
   if(summary)check(JSON.stringify(summary)===JSON.stringify(checked));
   summary=checked;
  }finally{staged.close()}
  clean(source);clean(destination);sync(temp);
  // Atomic publication without rename-over-existing semantics.
  linkSync(temp,destination);
  unlinkSync(temp);
  sync(stage);sync(parent);
  return {mode,sha256:digest,...summary,reviewRequired:true,deploymentEnabled:false};
 }finally{rmSync(stage,{recursive:true,force:true})}
}
try{console.log(JSON.stringify(await recover(process.argv.slice(2))))}
catch{
 console.error('Journal operation failed. Check the private paths, original journal, trusted digest and destination. Inspect any interrupted publication before retrying.');
 process.exitCode=1;
}
