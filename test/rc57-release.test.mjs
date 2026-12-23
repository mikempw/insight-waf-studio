import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {copyFileSync,existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
function dir(t){
  const path=mkdtempSync(join(tmpdir(),'rc57-'));
  t.after(()=>rmSync(path,{recursive:true,force:true}));
  return path;
}
function run(args=[],status=1,base=root){
  const proc=spawnSync(process.execPath,[join(base,'scripts/release-readiness.mjs'),...args],{
    cwd:tmpdir(),encoding:'utf8',timeout:10000
  });
  assert.equal(proc.status,status,proc.stderr);
  const result=JSON.parse(proc.stdout);
  assert.equal(result.productionReady,false);
  assert.equal(result.deploymentEnabled,false);
  assert.equal(result.status,'BLOCKED');
  assert.deepEqual(result.scope.qualifiedOperations,[]);
  assert.equal(result.errors.length===0,status===1);
  return result;
}

test('release report separates historical outages, fixture recovery and validation-only evidence',()=>{
  const {evidence,historical,journal,blockers}=run();
  assert.equal(evidence.length,5);
  assert.deepEqual(historical.rc60,{forward:18,combined:18,explicitTagControls:2,
    modules:['asm,ltm','apm,ltm'],unchanged:true,validationOnly:true,rollbackVerified:false});
  assert.equal(historical.rc52.attempts,32);
  assert.equal(historical.rc52.failedAttempts,5);
  assert.deepEqual(historical.rc52.resumeRoles,['active','active']);
  assert.equal(historical.rc52.crash,'QUARANTINED');
  assert.equal(historical.rc54.validationOnlyBatches,12);
  assert.equal(historical.rc54.rollbackVerified,false);
  assert.equal(historical.rc56.holdsAtReportTime,2);
  assert.equal(historical.rc58.matchedDevices,2);
  assert.equal(historical.rc58.decision.status,'HOLD');
  assert.equal(historical.rc58.decision.reentryAuthorized,false);
  assert.equal(journal.status,'NOT_INSPECTED');
  for(const id of ['recovery','continuity','adapter','inventory']) assert.ok(blockers.some(b=>b.id===id));
});

test('journal counts are read-only and include interrupted work without exposing details',t=>{
  const path=join(dir(t),'private.sqlite');
  openJournal(path).close();
  assert.equal(run(['--journal',path]).journal.pending,0);
  const db=new DatabaseSync(path);
  try{
    for(const state of ['QUARANTINED','APPLYING','VERIFIED','APPROVED','CANCELLED','RECOVERED_FAILURE'])
      db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)').run(state,'private-device-'+state,'secret-author','peer',1,2,state);
  }finally{db.close()}
  const before=readFileSync(path);
  const report=run(['--journal',path]);
  assert.deepEqual(report.journal,{status:'OBSERVED',total:6,pending:2,quarantined:1});
  assert.ok(report.blockers.some(b=>b.id==='pending'));
  assert.doesNotMatch(JSON.stringify(report),/private-device|secret-author|private.sqlite/);
  assert.deepEqual(readFileSync(path),before);
});

test('missing and invalid journals fail closed without initialization',t=>{
  const path=join(dir(t),'missing.sqlite');
  run(['--journal',path],2);
  assert.equal(existsSync(path),false);
  writeFileSync(path,'invalid');
  run(['--journal',path],2);
  assert.equal(readFileSync(path,'utf8'),'invalid');
  run(['--approve'],2);
});

test('a changed observation and missing reports cannot masquerade as evidence',t=>{
  const base=dir(t);
  mkdirSync(join(base,'scripts'));
  mkdirSync(join(base,'test'));
  const script='scripts/release-readiness.mjs';
  copyFileSync(join(root,script),join(base,script));
  const file='test/rc52-live.json';
  writeFileSync(join(base,file),readFileSync(join(root,file),'utf8').replace('XXXXX','BBBBB'));
  const report=run([],2,base);
  assert.deepEqual(report.historical,{});
  assert.equal(report.errors.length,5);
});

test('controller incidents are visible even without a pending rehearsal',t=>{
  const path=join(dir(t),'lab.sqlite');
  openJournal(path).close();
  const db=new DatabaseSync(path);
  db.exec("CREATE TABLE lab_controller(owner TEXT); INSERT INTO lab_controller VALUES('private-owner')");
  db.close();
  const result=run(['--journal',path]);
  assert.equal(result.journal.pending,0);
  assert.equal(result.journal.controllerHeld,true);
  assert.ok(result.blockers.some(b=>b.id==='controller'));
  assert.doesNotMatch(JSON.stringify(result),/private-owner/);
});
