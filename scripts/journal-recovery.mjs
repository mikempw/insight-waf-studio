// Offline Linux/WSL only. Restore into a fresh, isolated file for review.
// Never replace a controller journal or take over an existing reservation.
import {DatabaseSync,backup} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {dirname,join,resolve} from 'node:path';
import {closeSync,constants,copyFileSync,createReadStream,fsyncSync,linkSync,
 lstatSync,mkdtempSync,openSync,realpathSync,rmSync,unlinkSync} from 'node:fs';
import {controllerSchema,retirementSchema} from '../lib/journal-extensions.mjs';
import {openJournal} from '../lib/execution-journal.mjs';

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
function schema(db){
 return db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").all();
}
function inspect(db,required){
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
 check(db.prepare('PRAGMA journal_mode').get().journal_mode==='delete');
 const actual=schema(db);
 const expected=[...required.core];
 // Extensions are optional, but each present group must be complete.
 for(const group of required.extensions){
  if(group.some(item=>actual.some(x=>x.name===item.name)))expected.push(...group);
 }
 check(actual.length===expected.length);
 for(const item of expected)check(actual.some(x=>x.type===item.type&&x.name===item.name&&
  x.sql?.replaceAll('\r\n','\n')===item.sql?.replaceAll('\r\n','\n')));
 const integrity=db.prepare('PRAGMA integrity_check').all();
 check(integrity.length===1&&integrity[0].integrity_check==='ok');
 check(!db.prepare('PRAGMA foreign_key_check').get());
 const watermark=db.prepare('SELECT watermark FROM rehearsal_clock WHERE singleton=1').get().watermark;
 check(Number.isSafeInteger(watermark)&&watermark>=0);
 check(!db.prepare(`SELECT 1 FROM rehearsals r WHERE r.state IS NOT
  (SELECT event FROM rehearsal_events WHERE scope=r.scope ORDER BY seq DESC LIMIT 1)`).get());
 check(!db.prepare(`SELECT 1 FROM (
  SELECT seq,at,event,row_number() OVER (ORDER BY seq) AS expected,
    lag(at,1,0) OVER (ORDER BY seq) AS prior,
    row_number() OVER (PARTITION BY scope ORDER BY seq) AS position
  FROM rehearsal_events)
  WHERE seq<>expected OR at<=0 OR at<prior OR at>? OR (position=1)<>(event='APPROVED')`).get(watermark));
 const count=table=>db.prepare('SELECT COUNT(*) n FROM '+table).get().n;
 const optional=table=>actual.some(x=>x.name===table)?count(table):0;
 return {watermark,rehearsals:count('rehearsals'),events:count('rehearsal_events'),
  quarantined:db.prepare("SELECT count(*) n FROM rehearsals WHERE state='QUARANTINED'").get().n,
  controllerHolds:optional('lab_controller'),dispositions:optional('incident_retirements')};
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
 const temp=join(stage,'checked.sqlite'),reference=join(stage,'reference.sqlite');
 try{
  openJournal(reference).close();
  const model=new DatabaseSync(reference);
  let required,summary;
  try{
   required={core:schema(model),extensions:[]};
   for(const ddl of [controllerSchema,retirementSchema]){
    const before=new Set(schema(model).map(x=>x.name));
    model.exec(ddl);
    required.extensions.push(schema(model).filter(x=>!before.has(x.name)));
   }
  }finally{model.close()}
  if(mode==='backup'){
   const db=new DatabaseSync(source,{readOnly:true});
   try{
    summary=inspect(db,required);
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
   const checked=inspect(staged,required);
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
