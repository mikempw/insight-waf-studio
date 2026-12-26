// Read-only snapshot of the original journal, used by both Studio and
// enterprise checks. Do not depend on either authorization path here.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {userInfo} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {inspectJournal} from './journal-integrity.mjs';
import {labJournal} from '../test/rc57-authority.mjs';
import {compareIncidents} from '../test/rc58-review.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed admission evidence')};
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
function identity(path){
 const st=lstatSync(path,{bigint:true});
 check(st.isFile()&&st.uid===BigInt(process.getuid())&&st.nlink===1n&&
  (st.mode&0o7777n)===0o600n&&realpathSync(path)===path);
 return [st.dev,st.ino,st.size,st.ctimeNs,st.mtimeNs];
}
export function readSnapshot(path,work){
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
  return work(db);
 }finally{db.close()}
}
export function original(){
 const base=userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/';
 const manifest=base+'expectations.json',backup=base+'rc50.sqlite',path=labJournal();
 const files=()=>[path,manifest,backup].map(identity);
 const ids=files(),bytes=readFileSync(manifest),{targets,archive}=JSON.parse(bytes);
 check(hash(readFileSync(backup))===archive);
 const result=readSnapshot(path,db=>readSnapshot(backup,prior=>{
  const summary=inspectJournal(db,{includeRecovery:true});
  check(prior.prepare('PRAGMA integrity_check').get().integrity_check==='ok');
  const journalDigest=compareIncidents(prior,db,targets);
  const pair=db.prepare("SELECT target,scope FROM rehearsals WHERE state='QUARANTINED' ORDER BY scope")
   .all().map(r=>[r.target,r.scope]);
  return {path,ids,summary,binding:{inventory:hash(bytes),journalDigest,pair}};
 }));
 check(isDeepStrictEqual(ids,files()));
 return result;
}
