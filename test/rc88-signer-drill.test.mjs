import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,chmodSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';
import {createSigners} from '../lib/recovery-custody.mjs';

const linux={skip:process.platform!=='linux'};
const cli=fileURLToPath(new URL('../scripts/rc88-local-recovery.mjs',import.meta.url));
const plan={requestId:'test',author:'staff',target:'fixture',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
   .map((field,i)=>[field,String(i+1).repeat(64)]))};

function prepare(t,change){
 const dir=mkdtempSync('/tmp/rc88-key-check-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const [file,a,b,backup]=['original.sqlite','observer','reviewer','protected'].map(name=>join(dir,name));
 const x=randomBytes(32),y=randomBytes(32),pass=randomBytes(32).toString('hex');
 const {observer,reviewer}=createSigners(a,x,b,y);
 const authority={observer:observer.publicKey,reviewer:reviewer.publicKey};
 const j=openJournal(file,{clock:()=>100,recoveryKeys:authority});
 try{
  j.approve(plan,'admin',900);
  const scope=j.begin(plan);j.record(scope,'APPLYING');
  j.record(scope,'QUARANTINED');
 }finally{j.close()}
 if(change)change(file);
 chmodSync(file,0o600);
 const r=spawnSync(process.execPath,[cli,'backup',file,backup],{input:pass,encoding:'utf8',env:{}});
 assert.equal(r.status,0,r.stderr);
 const {encryptedSha256:pin}=JSON.parse(r.stdout);
 async function verify({left=a,right=b,one=x,two=y,digest=pin,ok=false}={}){
  const before=readFileSync(file),names=readdirSync(dir);
  const proc=spawn(process.execPath,[cli,'verify-signers',backup,digest,left,right],{
   stdio:['pipe','pipe','pipe','pipe','pipe'],env:{},timeout:20000});
  const done=once(proc,'close');
  let out='',err='';
  proc.stdout.on('data',b=>out+=b);
  proc.stderr.on('data',b=>err+=b);
  for(const [i,data] of [[0,pass],[3,one],[4,two]]){
   proc.stdio[i].on('error',()=>{});
   proc.stdio[i].end(data);
  }
  assert.deepEqual(await done,[ok?0:1,null],err);
  for(const value of [dir,pass,x.toString('hex'),y.toString('hex'),'fixture','signature'])
   assert.ok(!(out+err).includes(value));
  assert.deepEqual(before,readFileSync(file));
  assert.deepEqual(names,readdirSync(dir));
  if(!ok){assert.equal(out,'');assert.match(err,/Offline recovery failed/);return}
  const result=JSON.parse(out);
  assert.equal(result.encryptedSha256,pin);
  assert.equal(result.mode,'verify-signers');
  assert.equal(result.recovery.signerAccessTested,true);
  assert.equal(result.recovery.deviceRecoveryVerified,false);
  assert.equal(result.reviewCopyRetained,false);
  assert.equal(result.quarantined,1);
  assert.equal(result.reentryAuthorized,false);
  assert.equal(result.deploymentEnabled,false);
 }
 return {verify,x,y,a,b,dir};
}

test('a fresh process proves both restored keys match the held journal and does not release it',linux,async t=>{
 const {verify,x,y,a,b,dir}=prepare(t);
 await verify({ok:true});
 await verify({one:y,two:x,left:b,right:a});
 await verify({one:randomBytes(32)});
 await verify({two:x});
 await verify({one:x.subarray(1)});
 await verify({two:Buffer.concat([y,Buffer.alloc(1)])});
 await verify({digest:'0'.repeat(64)});
 const other=join(dir,'replacement'),different=join(dir,'different');
 createSigners(other,x,different,y);
 await verify({left:other,right:different});
});

test('matching keys cannot compensate for a missing plan or another open signer pair',linux,async t=>{
 const missing=prepare(t,file=>{
  const db=new DatabaseSync(file);
  try{db.exec('DELETE FROM recovery_plans')}finally{db.close()}
 });
 await missing.verify();
 const mixed=prepare(t,file=>{
  const {observer,reviewer}=createSigners(file+'.a',randomBytes(32),file+'.b',randomBytes(32));
  const j=openJournal(file,{clock:()=>110,recoveryKeys:{observer:observer.publicKey,reviewer:reviewer.publicKey}});
  try{j.approve({...plan,target:'other'},'admin',900)}finally{j.close()}
 });
 await mixed.verify();
});
