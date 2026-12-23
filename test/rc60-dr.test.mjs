import {controllerSchema,retirementSchema} from '../lib/journal-extensions.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,statSync,rmSync,readFileSync,writeFileSync,existsSync,
 symlinkSync,chmodSync,unlinkSync,linkSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {openJournal} from '../lib/execution-journal.mjs';
import {fixtures} from './rc56-recovery.mjs';
import {guardedOperation} from './rc59-controller.mjs';

const script=fileURLToPath(new URL('../scripts/journal-recovery.mjs',import.meta.url));
const linux={skip:process.platform!=='linux'};
const plan={requestId:'first',target:'ve',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter'].map((k,i)=>[k,String(i+1).repeat(64)]))};
function setup(t){
 const dir=mkdtempSync(join(tmpdir(),'rc60-journal-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const src=join(dir,'sample.sqlite'),dst=join(dir,'backup.sqlite'),out=join(dir,'restore.sqlite');
 const j=openJournal(src,{clock:()=>100,...fixtures()});
 const scope=j.approve(plan,'peer',200);
 j.begin(plan);j.record(scope,'APPLYING');j.record(scope,'QUARANTINED');
 const history=j.history(scope),challenge=j.recoveryChallenge(scope);
 j.close();chmodSync(src,0o600);
 return {src,dst,out,scope,history,challenge};
}
function run(success,...args){
 const r=spawnSync(process.execPath,[script,...args],{encoding:'utf8',timeout:10000});
 assert.equal(r.status,success?0:1,r.stderr);
 assert.doesNotMatch(r.stdout+r.stderr,/sample.sqlite|creator|peer/);
 if(success)return JSON.parse(r.stdout);
}

test('cold backup survives source loss with journal and controller holds intact',linux,async t=>{
 const {src,dst,out,scope,history,challenge}=setup(t);
 const db=new DatabaseSync(src);
 db.exec(`${controllerSchema};
  INSERT INTO lab_controller VALUES(1,'controller','journal50',100)`);
 db.close();
 const before=readFileSync(src);
 const result=run(true,'backup',src,dst);
 assert.deepEqual(readFileSync(src),before);
 assert.equal(result.sha256,createHash('sha256').update(readFileSync(dst)).digest('hex'));
 assert.equal(result.quarantined,1);
 assert.equal(result.events,4);
 assert.equal(result.controllerHolds,1);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(statSync(dst).mode&0o777,0o600);
 unlinkSync(src);
 const restored=run(true,'restore',dst,out,result.sha256);
 assert.deepEqual(restored,{...result,mode:'restore'});
 assert.equal(statSync(out).mode&0o777,0o600);
 await assert.rejects(guardedOperation(out,'journal50',()=>assert.fail()),/busy or interrupted/);
 const j=openJournal(out,{clock:()=>110});
 try{
  assert.deepEqual(j.history(scope),history);
  assert.deepEqual(j.recoveryChallenge(scope),challenge);
  assert.deepEqual(j.recoveryPlan(scope),plan);
  assert.deepEqual(j.pending(),[{target:'ve',scope,state:'QUARANTINED'}]);
  const next={...plan,target:'VE',requestId:'new'};
  j.approve(next,'peer',200);
  assert.throws(()=>j.begin(next),/UNIQUE/);
 }finally{j.close()}
});
test('restore rejects wrong digest, changed bytes and existing SQLite files',linux,t=>{
 const {src,dst,out}=setup(t);
 const {sha256}=run(true,'backup',src,dst);
 const keep=readFileSync(src);
 run(false,'restore',dst,src,sha256);
 assert.deepEqual(readFileSync(src),keep);
 run(false,'backup',src,dst);
 run(false,'restore',dst,out);
 run(false,'restore',dst,out,'a'.repeat(64));
 writeFileSync(out+'-wal','held');
 run(false,'restore',dst,out,sha256);
 unlinkSync(out+'-wal');
 const data=readFileSync(dst);data[data.length-1]^=1;writeFileSync(dst,data);
 run(false,'restore',dst,out,sha256);
 assert.equal(existsSync(out),false);
});
test('unsafe paths, missing journal, missing lock or broken event sequence fail closed',linux,t=>{
 const {src,dst,out}=setup(t);
 run(false,'backup',out,dst);
 assert.equal(existsSync(out),false);
 symlinkSync(src,out);run(false,'backup',out,dst);unlinkSync(out);
 linkSync(src,out);run(false,'backup',src,dst);unlinkSync(out);
 chmodSync(src,0o644);run(false,'backup',src,dst);chmodSync(src,0o600);
 const db=new DatabaseSync(src);
 db.exec('DELETE FROM rehearsal_events WHERE seq=2');
 run(false,'backup',src,dst);
 db.exec("INSERT INTO rehearsal_events SELECT 2,scope,'STARTED',100 FROM rehearsals");
 db.exec("UPDATE rehearsal_events SET event='APPLIED' WHERE seq=4");
 run(false,'backup',src,dst);
 db.exec("UPDATE rehearsal_events SET event='QUARANTINED' WHERE seq=4; DROP INDEX rehearsal_lock");
 db.close();
 run(false,'backup',src,dst);
 assert.equal(existsSync(dst),false);
});

test('journal extensions require their exact schema and all immutability triggers',linux,t=>{
 const {src,dst,out}=setup(t);
 const db=new DatabaseSync(src);
 try{
  db.exec('CREATE TABLE lab_controller(owner TEXT)');
  run(false,'backup',src,dst);
  db.exec('DROP TABLE lab_controller');
  db.exec(retirementSchema);
  run(true,'backup',src,dst);
  db.exec('DROP TRIGGER retirement_no_delete');
  run(false,'backup',src,out);
  db.exec('CREATE TRIGGER retirement_no_delete BEFORE DELETE ON incident_retirements BEGIN SELECT 1; END');
  run(false,'backup',src,out);
  assert.equal(existsSync(out),false);
 }finally{db.close()}
});
