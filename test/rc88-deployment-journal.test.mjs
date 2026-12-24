import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {journalSchema} from '../lib/execution-journal.mjs';

const plan=Object.freeze({
  requestId:'request-1',author:'operator',target:'ve-a',operation:'ltm.pool.modify',
  probeCount:2,postProfile:'9'.repeat(64),expected:'7'.repeat(64),
  version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:'a'.repeat(64),
  baseline:'b'.repeat(64),proposal:'c'.repeat(64),inverse:'d'.repeat(64),
  servicePlan:'e'.repeat(64),adapter:'f'.repeat(64)
});
const scope=readinessScope(plan);
const other={...plan,target:'VE-A',requestId:'request-2'};
function file(t){
  const dir=mkdtempSync(join(tmpdir(),'studio-journal-'));
  const connections=[];
  t.after(()=>{
    for(const db of connections)if(db.isOpen)db.close();
    rmSync(dir,{recursive:true,force:true});
  });
  return ()=>{
    const db=new DatabaseSync(join(dir,'journal.db'));
    connections.push(db);
    return db;
  };
}

test('strict plan validation, replay prevention and caller transaction isolation',t=>{
  const db=file(t)();
  const journal=deploymentJournal(db);
  assert.equal(journal.status(scope),null);
  assert.throws(()=>journal.status(Buffer.from(scope)));
  for(const invalid of [null,{...plan,token:'unexpected'},{...plan,ha:'Pair'},
    {...plan,inverse:plan.proposal},new Proxy(plan,{})])assert.throws(()=>journal.begin(invalid));
  db.exec('BEGIN');
  assert.throws(()=>journal.begin(plan));
  assert.equal(db.isTransaction,true);
  db.exec('ROLLBACK');
  assert.equal(journal.begin(plan),scope);
  assert.throws(()=>journal.record(scope,{event:'CANCELLED'}));
  assert.throws(()=>journal.record('0'.repeat(64),'CANCELLED'));
  journal.record(scope,'CANCELLED');
  assert.throws(()=>journal.begin(plan));
  assert.throws(()=>journal.begin({...plan,target:'ve-b'}));
  assert.throws(()=>journal.begin({...plan,target:'ve-b',requestId:'REQUEST-1'}));
  assert.equal(journal.status(scope),'CANCELLED');
});

const paths=[
  ['CANCELLED'],
  ['DISPATCHING','APPLIED','VERIFIED'],
  ['DISPATCHING','RESTORING','RECOVERED'],
  ['DISPATCHING','APPLIED','RESTORING','RECOVERED'],
  ['DISPATCHING','QUARANTINED'],
  ['DISPATCHING','APPLIED','QUARANTINED'],
  ['DISPATCHING','RESTORING','QUARANTINED']
];
for(const path of paths)test('durable path '+path.join(' > '),t=>{
  const open=file(t),db=open(),owner=deploymentJournal(db);
  owner.begin(plan);
  const peer=deploymentJournal(open());
  let current='RESERVED';
  for(const event of path){
    assert.equal(peer.status(scope),current);
    assert.throws(()=>peer.record(scope,event));
    assert.throws(()=>peer.begin(other));
    assert.throws(()=>owner.record(scope,current));
    assert.equal(owner.record(scope,event),undefined);
    current=event;
  }
  for(const attempt of ['RESERVED',...new Set(paths.flat())])assert.throws(()=>owner.record(scope,attempt));
  assert.deepEqual(db.prepare('SELECT event FROM deployment_events ORDER BY seq').all().map(e=>e.event),
    ['RESERVED',...path]);
  db.close();
  const reopened=deploymentJournal(open());
  assert.equal(reopened.status(scope),current);
  assert.throws(()=>reopened.begin(plan));
  if(current==='QUARANTINED')assert.throws(()=>reopened.begin(other));
  else assert.equal(reopened.begin(other),readinessScope(other));
  assert.ok(reopened.begin({...plan,target:'ve-b',requestId:'request-3'}));
});

test('reject skipped steps and keep abandoned targets locked after restart',t=>{
  const open=file(t);
  for(const [i,path] of [[],['DISPATCHING'],['DISPATCHING','APPLIED'],['DISPATCHING','RESTORING']].entries()){
    const db=open(),journal=deploymentJournal(db);
    const p={...plan,target:'ve-'+i,requestId:'orphan-'+i},key=journal.begin(p);
    for(const event of path)journal.record(key,event);
    for(const event of ['RESERVED','CANCELLED','DISPATCHING','APPLIED','VERIFIED','RESTORING','RECOVERED','QUARANTINED']){
      if(paths.some(candidate=>candidate[path.length]===event&&path.every((e,j)=>candidate[j]===e)))continue;
      assert.throws(()=>journal.record(key,event));
    }
    db.close();
    const restarted=deploymentJournal(open());
    assert.equal(restarted.status(key),path.at(-1)??'RESERVED');
    assert.throws(()=>restarted.begin({...p,requestId:'retry-'+i}));
    for(const event of ['CANCELLED','VERIFIED','RECOVERED','QUARANTINED'])assert.throws(()=>restarted.record(key,event));
  }
});

test('rehearsal schema remains intact and unusable as deployment storage',t=>{
  const db=file(t)();
  db.exec(journalSchema);
  db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)').run(scope,plan.target,plan.author,'reviewer',1,2,'QUARANTINED');
  const before=db.prepare('SELECT * FROM sqlite_schema').all();
  assert.throws(()=>deploymentJournal(db),/isolated/);
  assert.deepEqual(db.prepare('SELECT * FROM sqlite_schema').all(),before);
  assert.equal(db.prepare('SELECT state FROM rehearsals').get().state,'QUARANTINED');
});

test('fail closed on downgraded durability, contention and inconsistent projection',t=>{
  const open=file(t),db=open(),journal=deploymentJournal(db);
  db.exec('PRAGMA synchronous=OFF');
  assert.throws(()=>journal.begin(plan));
  db.exec('PRAGMA synchronous=FULL; PRAGMA journal_mode=MEMORY');
  assert.throws(()=>journal.begin(plan));
  db.exec('PRAGMA journal_mode=DELETE');
  const peer=open();
  peer.exec('BEGIN IMMEDIATE');
  assert.throws(()=>journal.begin(plan));
  peer.exec('ROLLBACK');
  assert.equal(journal.status(scope),null);
  journal.begin(plan);
  journal.record(scope,'DISPATCHING');
  journal.record(scope,'QUARANTINED');
  db.exec("UPDATE deployments SET state='VERIFIED'");
  assert.throws(()=>journal.begin(other));
  assert.throws(()=>deploymentJournal(peer));
});

test('a blocked commit rolls back the terminal event and keeps the lock',t=>{
  const open=file(t),db=open(),journal=deploymentJournal(db);
  journal.begin(plan);
  journal.record(scope,'DISPATCHING');
  journal.record(scope,'APPLIED');
  const reader=open();
  reader.exec('BEGIN');
  assert.equal(reader.prepare('SELECT state FROM deployments').get().state,'APPLIED');
  assert.throws(()=>journal.record(scope,'VERIFIED'),{errcode:5});
  assert.equal(db.isTransaction,false);
  reader.exec('ROLLBACK');
  assert.equal(journal.status(scope),'APPLIED');
  assert.equal(reader.prepare('SELECT count(*) AS n FROM deployment_events').get().n,3);
  assert.throws(()=>journal.begin(other));
  journal.record(scope,'QUARANTINED');
  assert.equal(journal.status(scope),'QUARANTINED');
});
