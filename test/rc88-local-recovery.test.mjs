import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {chmodSync,existsSync,linkSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,realpathSync,
 rmSync,statSync,symlinkSync,unlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import {setTimeout as wait} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {spawn,spawnSync} from 'node:child_process';
import {openJournal} from '../lib/execution-journal.mjs';
import {controllerSchema} from '../lib/journal-extensions.mjs';
import {fixtures} from './rc56-recovery.mjs';
import {guardedOperation} from './rc59-controller.mjs';

const cli=fileURLToPath(new URL('../scripts/rc88-local-recovery.mjs',import.meta.url));
const linux={skip:process.platform!=='linux'};
const sha=input=>createHash('sha256').update(input).digest('hex');
const secret=randomBytes(32).toString('base64');
const plan={requestId:'sample',author:'private-creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))};
function setup(t){
 const root=realpathSync(mkdtempSync(join(tmpdir(),'rc88-local-')));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const src=join(root,'private.sqlite'),dst=join(root,'private.enc'),out=join(root,'restored.sqlite');
 const j=openJournal(src,{clock:()=>100,...fixtures()});
 const scopes=[];
 for(const target of ['primary','secondary']){
  const p={...plan,target};
  const scope=j.approve(p,'private-reviewer',200);
  j.record(j.begin(p),'APPLYING');
  j.record(scope,'QUARANTINED');
  scopes.push({scope,history:j.history(scope),challenge:j.recoveryChallenge(scope),p});
 }
 j.close();
 const db=new DatabaseSync(src);
 db.exec(controllerSchema+";INSERT INTO lab_controller VALUES(1,'private-owner','synthetic',100)");
 db.close();
 chmodSync(src,0o600);
 return {root,src,dst,out,scopes};
}
function invoke(ok,args,input=secret+'\n'){
 const r=spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:20000,input,env:{}});
 assert.equal(r.status,ok?0:1,r.stderr);
 assert.ok(!(r.stderr+r.stdout).includes(secret));
 assert.doesNotMatch(r.stderr+r.stdout,/private|sqlite|rc88-local-|secondary/);
 if(!ok){assert.equal(r.stdout,'');assert.match(r.stderr,/Offline recovery failed/);return}
 return JSON.parse(r.stdout);
}

test('two quarantines and the interrupted controller survive encrypted recovery into a fresh review file',linux,async t=>{
 const {root,src,dst,out,scopes}=setup(t),source=readFileSync(src);
 const report=invoke(true,['backup',src,dst]);
 const bytes=readFileSync(dst);
 assert.equal(sha(bytes),report.encryptedSha256);
 assert.equal(report.quarantined,2);
 assert.equal(report.controllerHolds,1);
 assert.equal(report.events,8);
 assert.equal(report.journalRestoreChecked,true);
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.reentryAuthorized,false);
 assert.equal(report.reviewRequired,true);
 assert.equal(statSync(dst).mode&0o7777,0o600);
 for(const text of ['SQLite format','private-owner','private-creator',secret,...scopes.map(r=>r.scope)])
  assert.ok(!bytes.includes(text));
 assert.deepEqual(readFileSync(src),source);
 const other=join(root,'second.enc');
 const repeat=invoke(true,['backup',src,other],secret);
 assert.notEqual(repeat.encryptedSha256,report.encryptedSha256);
 unlinkSync(src);
 const restored=invoke(true,['restore',dst,out,report.encryptedSha256],secret+'\r\n');
 assert.deepEqual(restored,{...report,mode:'restore'});
 assert.equal(statSync(out).mode&0o7777,0o600);
 const j=openJournal(out,{clock:()=>100});
 try{
  for(const {scope,history,challenge,p} of scopes){
   assert.deepEqual(j.history(scope),history);
   assert.deepEqual(j.recoveryChallenge(scope),challenge);
   assert.deepEqual(j.recoveryPlan(scope),p);
  }
 }finally{j.close()}
 await assert.rejects(guardedOperation(out,'journal50',()=>assert.fail()),/busy or interrupted/);
 assert.deepEqual(readdirSync(root).sort(),['private.enc','restored.sqlite','second.enc']);
});

test('wrong passphrase, missing pin, envelope corruption and recomputed pins cannot publish a database',linux,t=>{
 const {src,dst,out}=setup(t);
 const {encryptedSha256}=invoke(true,['backup',src,dst]);
 const bytes=readFileSync(dst),args=['restore',dst,out];
 invoke(false,args);
 invoke(false,[...args,sha('other')]);
 invoke(false,[...args,encryptedSha256],secret+'wrong');
 for(const index of [0,20,36,64,bytes.length-1]){
  const changed=Buffer.from(bytes);
  changed[index]^=1;
  writeFileSync(dst,changed);
  invoke(false,[...args,sha(changed)]);
 }
 writeFileSync(dst,bytes.subarray(0,48));
 invoke(false,[...args,sha(readFileSync(dst))]);
 assert.equal(existsSync(out),false);
});

test('private canonical paths, isolated targets, valid schema and stdin-only passphrases are mandatory',linux,t=>{
 const {root,src,dst,out}=setup(t);
 const backup=['backup',src,dst];
 for(const input of ['','short',' '.repeat(20),secret+'\nextra',secret+'\0','x'.repeat(1025)])
  invoke(false,backup,input);
 invoke(false,[...backup,'argument']);
 chmodSync(src,0o644);invoke(false,backup);chmodSync(src,0o600);
 chmodSync(root,0o755);invoke(false,backup);chmodSync(root,0o700);
 symlinkSync(src,out);invoke(false,['backup',out,dst]);unlinkSync(out);
 linkSync(src,out);invoke(false,backup);unlinkSync(out);
 writeFileSync(dst+'-wal','busy');invoke(false,backup);unlinkSync(dst+'-wal');
 invoke(false,['backup',src,src+'-journal']);
 const {encryptedSha256}=invoke(true,backup);
 const snapshot=readFileSync(dst);
 invoke(false,backup);
 assert.deepEqual(readFileSync(dst),snapshot);
 const restore=dest=>invoke(false,['restore',dst,dest,encryptedSha256]);
 const before=readFileSync(src);
 restore(src);
 assert.deepEqual(readFileSync(src),before);
 writeFileSync(out+'-shm','busy');restore(out);unlinkSync(out+'-shm');
 const active=join(root,'.local/state/insight-studio/rehearsal');
 mkdirSync(active,{recursive:true,mode:0o700});
 restore(join(active,'rc50.sqlite'));
 assert.equal(existsSync(join(active,'rc50.sqlite')),false);
 const db=new DatabaseSync(src);db.exec('DROP INDEX rehearsal_lock');db.close();
 invoke(false,['backup',src,out]);
 assert.equal(existsSync(out),false);
});

test('a changed source generation invalidates the pending backup',linux,async t=>{
 const {root,src,dst}=setup(t);
 const child=spawn(process.execPath,[cli,'backup',src,dst],{timeout:15000,env:{}});
 const done=once(child,'close');
 try{
  const end=Date.now()+10000;
  while(!readdirSync(root).some(name=>name.startsWith('.encrypted-journal-'))){
   assert.ok(Date.now()<end&&child.exitCode===null);
   await wait(10);
  }
  const db=new DatabaseSync(src);
  db.exec('UPDATE rehearsal_clock SET watermark=101');
  db.close();
  child.stdin.end(secret);
  assert.deepEqual(await done,[1,null]);
  assert.deepEqual(readdirSync(root),['private.sqlite']);
 }finally{if(child.exitCode===null)child.kill()}
});

test('standalone drill validates restoration without publishing a reusable backup or changing the journal',linux,t=>{
 const {root,src,dst}=setup(t),before=readFileSync(src);
 const report=invoke(true,['drill',src],'');
 assert.equal(report.mode,'drill');
 assert.equal(report.backupRetained,false);
 assert.equal(report.journalRestoreChecked,true);
 assert.equal(report.quarantined,2);
 assert.equal(report.controllerHolds,1);
 assert.equal(report.reentryAuthorized,false);
 assert.equal(report.deploymentEnabled,false);
 assert.ok(!('encryptedSha256' in report));
 invoke(false,['drill',src,dst],'');
 assert.deepEqual(readdirSync(root),['private.sqlite']);
 assert.deepEqual(readFileSync(src),before);
});

test('a verified journal copy distinguishes missing recovery inputs from a complete plan inventory',linux,t=>{
 const {src}=setup(t);
 const check=(missingPlans,missingAuthorityPairs,missingChallenges)=>{
  const report=invoke(true,['drill',src],'');
  assert.deepEqual(report.recovery,{openChanges:2,missingPlans,missingAuthorityPairs,missingChallenges,
   signerAccessTested:false,deviceRecoveryVerified:false});
  assert.equal(report.reentryAuthorized,false);
 };
 check(0,0,0);
 const update=sql=>{
  const db=new DatabaseSync(src);
  try{db.exec(sql)}finally{db.close()}
 };
 update('DELETE FROM recovery_plans');
 check(2,0,0);
 update('DELETE FROM recovery_authorities WHERE scope=(SELECT min(scope) FROM recovery_authorities)');
 check(2,1,1);
});

test('a changed plan, broken signer pin or mismatched quarantine time cannot be backed up as intact',linux,t=>{
 for(const change of [
  "UPDATE recovery_plans SET plan=json_set(plan,'$.target','another')",
  "UPDATE recovery_plans SET plan=json_set(plan,'$.inverse',json_extract(plan,'$.proposal'))",
  "UPDATE recovery_plans SET plan=replace(plan,'{','{\"author\":\"alternate\",')",
  "UPDATE recovery_authorities SET reviewerKey=observer",
  "UPDATE recovery_authorities SET observer=observer||'!'",
  "UPDATE recovery_authorities SET held=held+1",
  "UPDATE recovery_authorities SET challenge='broken' WHERE scope=(SELECT min(scope) FROM recovery_authorities)"
 ]){
  const {src,dst}=setup(t);
  const db=new DatabaseSync(src);
  try{db.exec(change)}finally{db.close()}
  const before=readFileSync(src);
  invoke(false,['backup',src,dst]);
  assert.equal(existsSync(dst),false);
  assert.deepEqual(readFileSync(src),before);
 }
});
