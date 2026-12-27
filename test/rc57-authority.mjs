import {transportScopes} from './rc91-faststack-scopes.mjs';
// Private, attended Linux rehearsal. Never initialize or replace the journal
// on startup. The temporary fixture directory is not the identity store.
import {userInfo} from 'node:os';
import {lstatSync,realpathSync,readSync,closeSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {loadSigners} from '../lib/recovery-custody.mjs';
import {inspectJournal} from '../lib/journal-integrity.mjs';
import {decision} from '../lib/recovery-proof.mjs';

export function labJournal(){
 const {homedir,uid}=userInfo();
 const dir=homedir+'/.local/state/insight-studio/rehearsal';
 const db=dir+'/rc50.sqlite';
 assert.equal(realpathSync(db),db);
 const parent=lstatSync(dir),file=lstatSync(db);
 assert.ok(parent.isDirectory()&&parent.uid===uid&&(parent.mode&0o7777)===0o700);
 assert.ok(file.isFile()&&file.nlink===1&&file.uid===uid&&(file.mode&0o7777)===0o600);
 const check=new DatabaseSync(db,{readOnly:true});
 try{
  check.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
  inspectJournal(check);
 }finally{check.close()}
 return db;
}

// Both VEs belong to one isolated lab. Older HA tools can affect the
// partner without naming it, so an incident blocks the whole write surface.
const nonMutating=new Set([...transportScopes.map(key=>key+'91'),'filter91','shared91','dnsanswer91','namespace91','restore91','monitorwarn91','monitorfix91','quorum91','gateway91','tlsorder91','transition91','dnatwords91','availability91','priorityedit91','dnat91','backlog91','threshold91','dual91','affinity91','auto91','http91','edit91','acl91','order91','protocol91','transient91','ltm91','preserve88','capture91','compare91','requalify91','diskcheck91','postcapture91','postcompare91','postssl91','checkcopy94','checkoriginal94','servicecheck94','appdata93','return11492','trial12492','postcapacity91','postprovision91','postheld91','postfixes91','diskread91','capacitycheck91','provisioncheck91','reviewlist91','recovery91','baseline88','tmsh88','full88','cross88','predictions88','reviews88','access88','settings88','pair88','additions82','network82','merge82','profiles81','editor80','updates74','drift73','checkpoint72','resume72','inverse70','review65','review64','services63','baseline61','prefix60','contention59','review58','current54','visibility46','platform46','inventory','readiness',
 'capture','transaction','empty','catalog','dns-transaction','history-transaction','ilx-empty']);
export const isInspection=operation=>nonMutating.has(operation);
export function requireLabClear(operation){
 if(nonMutating.has(operation))return;
 const db=new DatabaseSync(labJournal(),{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;');
  assertLabClear(db);
 }finally{db.close()}
}
export function assertLabClear(db){
 const pending=db.prepare(`SELECT 1 FROM rehearsals WHERE state IS NULL OR state NOT IN
   ('APPROVED','CANCELLED','RECOVERED_FAILURE','VERIFIED') LIMIT 1`).get();
 if(pending)throw Error('Pending lab incident. No device change attempted.');
}

export function labAuthority(dir,observerSecret,reviewerSecret){
 const {observer,reviewer}=loadSigners(dir+'/observer.key',observerSecret,dir+'/reviewer.key',reviewerSecret);
 return {
  recoveryKeys:{observer:observer.publicKey,reviewer:reviewer.publicKey},
  attest(observation,identity,reviewedAt){
   const payload=JSON.stringify(observation);
   const observerSignature=observer.sign(payload);
   const reviewSignature=reviewer.sign(decision(payload,observerSignature,identity,reviewedAt));
   return {payload,observerSignature,reviewedAt,reviewSignature};
  }
 };
}

// A single supervisor may start a pair. Consume inherited descriptors once.
// Never accept secrets in argv, environment, MCP messages or journal rows.
let current;
export function attendedAuthority(){
 if(current)return current;
 assert.equal(process.env.STUDIO_LAB_SIGNER_FDS,'3,4');
 const buffers=[Buffer.alloc(33),Buffer.alloc(33)];
 try{
  for(const [i,b] of buffers.entries()){
   const fd=i+3;
   let offset=0;
   while(offset<b.length){
    const n=readSync(fd,b,offset,b.length-offset,null);
    if(!n)break;
    offset+=n;
   }
   closeSync(fd);
   assert.equal(offset,32);
  }
  current=labAuthority(userInfo().homedir+'/.local/state/insight-studio/signers',
   ...buffers.map(b=>b.subarray(0,32)));
  return current;
 }finally{for(const b of buffers)b.fill(0)}
}
