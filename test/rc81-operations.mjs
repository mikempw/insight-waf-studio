// Standalone Linux/WSL drill. Requires the RC.80 Git object and Node 24.
// All rows, signer identities and clocks are synthetic. No device transport.
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,rmSync,unlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
import {openJournal} from '../lib/execution-journal.mjs';
import {guardedOperation} from './rc59-controller.mjs';

assert.equal(process.platform,'linux');
assert.equal(process.versions.node.split('.')[0],'24');
process.umask(0o077);
const revision='233c5400774d8f6a82b7a7eb6992d240fa120635';
const root=fileURLToPath(new URL('../',import.meta.url));
const work=mkdtempSync(join(tmpdir(),'studio-rc81-operations-'));
const source=join(work,'fixture.sqlite'),old=join(work,'queued.sqlite');
const cold=join(work,'quarantined.sqlite'),restored=join(work,'restored.sqlite');
const hash=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
const run=(cwd,script,args,status=0)=>{
 const result=spawnSync(process.execPath,[script,...args],{cwd,timeout:15000,encoding:'utf8'});
 assert.equal(result.status,status,result.error?.message||result.stderr);
 return result;
};
function report(path){
 const value=JSON.parse(run(root,'scripts/release-readiness.mjs',['--journal',path],1).stdout);
 assert.deepEqual(value.errors,[]);
 assert.equal(value.status,'BLOCKED');
 assert.equal(value.productionReady,false);
 assert.equal(value.deploymentEnabled,false);
 assert.deepEqual(value.scope.qualifiedOperations,[]);
 return value;
}
function snapshot(path){
 const receipt=JSON.parse(run(work,'scripts/journal-recovery.mjs',['backup',source,path]).stdout);
 assert.equal(receipt.sha256,hash(path));
 assert.equal(receipt.reviewRequired,true);
 assert.equal(receipt.deploymentEnabled,false);
 return receipt;
}
const plan={requestId:'crash',target:'fixture-A',author:'operator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
   .map((name,i)=>[name,String(i+1).repeat(64)]))};
const plans=[plan,{...plan,requestId:'restore',target:'fixture-B'}];

try{
 const archive=execFileSync('git',['archive',revision,'lib','scripts/journal-recovery.mjs',
  'test/rc56-recovery.mjs','package.json'],{cwd:root,maxBuffer:16*1024*1024});
 execFileSync('tar',['xf','-'],{cwd:work,input:archive});
 assert.equal(JSON.parse(readFileSync(join(work,'package.json'))).version,'1.0.0-rc.80');
 // Keep the original signer material entirely inside the old process.
 const seed=run(work,'--input-type=module',['-e',`
  import {openJournal} from './lib/execution-journal.mjs';
  import {fixtures} from './test/rc56-recovery.mjs';
  const journal=openJournal('fixture.sqlite',{clock:()=>100,...fixtures()});
  const scopes=${JSON.stringify(plans)}.map(p=>journal.approve(p,'reviewer',1000));
  journal.close();
  console.log(JSON.stringify(scopes));
 `]);
 const scopes=JSON.parse(seed.stdout);
 const earlier=snapshot(old);
 assert.equal(earlier.events,2);
 assert.equal(earlier.quarantined,0);
 // Persist APPLYING and RESTORING records before abruptly losing their owner.
 const crash=spawnSync(process.execPath,['--input-type=module','-e',`
  import {openJournal} from './lib/execution-journal.mjs';
  const journal=openJournal('fixture.sqlite',{clock:()=>110});
  const [a,b]=${JSON.stringify(plans)}.map(p=>journal.begin(p));
  journal.record(a,'APPLYING');
  journal.record(b,'APPLYING');
  journal.record(b,'APPLIED');
  journal.record(b,'RESTORING');
  process.kill(process.pid,'SIGKILL');
 `],{cwd:work,timeout:10000,encoding:'utf8'});
 assert.equal(crash.error,undefined);
 assert.equal(crash.signal,'SIGKILL',crash.stderr);
 assert.equal(report(source).journal.pending,2);
 const hold=run(work,'--input-type=module',['-e',`
  import {openJournal} from './lib/execution-journal.mjs';
  const journal=openJournal('fixture.sqlite',{clock:()=>120});
  const challenges=${JSON.stringify(scopes)}.map(scope=>{
   journal.record(scope,'QUARANTINED');
   return journal.recoveryChallenge(scope);
  });
  journal.close();
  console.log(JSON.stringify(challenges));
 `]);
 const challenges=JSON.parse(hold.stdout);
 assert.notEqual(challenges[0].challenge,challenges[1].challenge);
 const latest=snapshot(cold);
 assert.equal(latest.quarantined,2);
 assert.equal(latest.events,10);
 const before=report(source);
 unlinkSync(source);
 const restore=(file,status)=>run(root,'scripts/journal-recovery.mjs',
  ['restore',file,restored,latest.sha256],status);
 // An earlier internally sound backup still holds unused approvals. An
 // independently retained current digest is essential to reject that copy.
 assert.equal(hash(old),earlier.sha256);
 assert.equal(report(old).journal.queued,2);
 assert.match(restore(old,1).stderr,/Journal operation failed/);
 assert.equal(existsSync(restored),false);
 // The RC.80 backup predates the per-plan inventory. Require RC.88 to
 // reconstruct it from the restored database, keeping the old receipt intact.
 assert.deepEqual(JSON.parse(restore(cold,0).stdout),{...latest,mode:'restore',
  recovery:{openChanges:2,missingPlans:0,missingAuthorityPairs:0,missingChallenges:0,
   signerAccessTested:false,deviceRecoveryVerified:false}});
 assert.equal(hash(restored),latest.sha256);
 const after=report(restored);
 assert.deepEqual(after.journal,before.journal);
 for(const id of ['pending','disposition','operations']){
  assert.ok(after.blockers.some(b=>b.id===id));
 }
 await assert.rejects(guardedOperation(restored,'journal50',()=>assert.fail('dispatch reached')),
  /Pending lab incident/);
 let now=119;
 const journal=openJournal(restored,{clock:()=>now});
 try{
  assert.throws(()=>journal.begin(plan),/clock moved backward/);
  now=130;
  assert.deepEqual(journal.pending(),plans.map(({target},i)=>({target,scope:scopes[i],state:'QUARANTINED'})));
  for(const [i,p] of plans.entries()){
   assert.deepEqual(journal.recoveryChallenge(scopes[i]),challenges[i]);
   assert.deepEqual(journal.recoveryPlan(scopes[i]),p);
   assert.equal(journal.approval(scopes[i]).consumed,true);
   assert.throws(()=>journal.begin(p),/Fresh unused/);
   const retry={...p,requestId:'retry',target:p.target.toUpperCase()};
   journal.approve(retry,'reviewer',1000);
   assert.throws(()=>journal.begin(retry),/UNIQUE constraint failed: rehearsals.target/);
  }
 }finally{journal.close()}
 assert.equal(report(restored).journal.pending,2);
 // A fresh checksum cannot turn an inconsistent state transition into valid
 // recovery history. Exercise validation after copying to the staging file.
 const damaged=join(work,'damaged.sqlite');
 const db=new DatabaseSync(restored);
 try{db.exec("UPDATE rehearsals SET state='VERIFIED' WHERE state='QUARANTINED'")}finally{db.close()}
 const bad=run(root,'scripts/journal-recovery.mjs',['restore',restored,damaged,hash(restored)],1);
 assert.match(bad.stderr,/Journal operation failed/);
 assert.equal(existsSync(damaged),false);
 const invalid=JSON.parse(run(root,'scripts/release-readiness.mjs',['--journal',restored],2).stdout);
 assert.equal(invalid.deploymentEnabled,false);
 assert.equal(invalid.journal.status,'UNAVAILABLE');
 assert.ok(invalid.errors.some(e=>e.id==='invalid_journal'));
 assert.equal(hash(cold),latest.sha256);
 console.log('PASS',process.version,'RC.80 synthetic controller loss, dual hold restore, stale backup, replay, competing writers and inconsistent journal checks');
}finally{rmSync(work,{recursive:true,force:true})}
