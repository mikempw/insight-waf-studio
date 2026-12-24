// Internal bookkeeping only. The controller must independently enforce the
// original rehearsal holds, inventory identity, approval and exclusive access.
// Supply a dedicated private local DatabaseSync file. In-memory is test-only.
import {DatabaseSync} from 'node:sqlite';
import {readinessScope} from './rc47-readiness.mjs';

const next=new Map([
  ['RESERVED',['CANCELLED','DISPATCHING']],
  ['DISPATCHING',['APPLIED','RESTORING','QUARANTINED']],
  ['APPLIED',['VERIFIED','RESTORING','QUARANTINED']],
  ['RESTORING',['RECOVERED','QUARANTINED']]
]);
const schema=[
  `CREATE TABLE deployments(
    scope TEXT PRIMARY KEY, requestId TEXT NOT NULL COLLATE NOCASE UNIQUE,
    target TEXT NOT NULL COLLATE NOCASE, plan TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('RESERVED','CANCELLED','DISPATCHING','APPLIED',
      'VERIFIED','RESTORING','RECOVERED','QUARANTINED'))
  ) STRICT`,
  `CREATE UNIQUE INDEX deployment_lock ON deployments(target)
    WHERE state NOT IN ('CANCELLED','VERIFIED','RECOVERED')`,
  `CREATE TABLE deployment_events(
    seq INTEGER PRIMARY KEY, scope TEXT NOT NULL REFERENCES deployments(scope),
    event TEXT NOT NULL, at INTEGER NOT NULL, UNIQUE(scope,event)
  ) STRICT`
];
const validScope=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
function check(ok,message='Invalid deployment journal'){
  if(!ok)throw Error(message);
}

function validate(db,initialize){
  const rows=db.prepare('SELECT sql FROM main.sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid').all();
  if(initialize&&!rows.length){
    for(const ddl of schema)db.exec(ddl);
    return;
  }
  check(rows.length===schema.length&&rows.every(({sql},i)=>sql.replaceAll('\r\n','\n')===schema[i].replaceAll('\r\n','\n')),
    'Expected an isolated deployment journal');
  if(initialize){
    check(db.prepare('PRAGMA main.integrity_check').get().integrity_check==='ok');
    check(!db.prepare('PRAGMA main.foreign_key_check').get());
  }
  // Refuse a damaged state projection. In particular a changed terminal
  // state must never make a quarantined target available for reuse.
  const events=db.prepare('SELECT event FROM main.deployment_events WHERE scope=? ORDER BY seq');
  for(const row of db.prepare('SELECT * FROM main.deployments').iterate()){
    const plan=JSON.parse(row.plan);
    check(readinessScope(plan)===row.scope&&plan.target===row.target&&plan.requestId===row.requestId);
    let state=null;
    for(const {event} of events.iterate(row.scope)){
      check(state===null?event==='RESERVED':next.get(state)?.includes(event));
      state=event;
    }
    check(state===row.state);
  }
}

export function deploymentJournal(db){
  check(db instanceof DatabaseSync&&!db.isTransaction,'Expected an idle SQLite connection');
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL');
  // Unfinished work is never adopted, even on reopening the same file.
  const owned=new Set();
  function transaction(fn,initialize=false){
    check(!db.isTransaction,'Expected an idle SQLite connection');
    db.exec('BEGIN IMMEDIATE');
    try{
      const mode=db.prepare('PRAGMA main.journal_mode').get().journal_mode;
      check(['delete','truncate','persist','wal'].includes(mode)||(mode==='memory'&&!db.location()),
        'Durable SQLite journal required');
      check(db.prepare('PRAGMA main.synchronous').get().synchronous>=2&&
        db.prepare('PRAGMA foreign_keys').get().foreign_keys===1);
      validate(db,initialize);
      const result=fn();
      db.exec('COMMIT');
      return result;
    }catch(error){
      if(db.isTransaction)db.exec('ROLLBACK');
      throw error;
    }
  }
  transaction(()=>{},true);
  function append(scope,event){
    db.prepare('INSERT INTO main.deployment_events(scope,event,at) VALUES(?,?,?)').run(scope,event,Date.now());
  }
  function read(scope){
    return db.prepare('SELECT state FROM main.deployments WHERE scope=?').get(scope)?.state??null;
  }
  function begin(plan){
    const scope=readinessScope(plan);
    check(scope,'Invalid deployment plan');
    const saved=JSON.stringify(plan);
    check(readinessScope(JSON.parse(saved))===scope,'Invalid deployment plan');
    transaction(()=>{
      db.prepare('INSERT INTO main.deployments(scope,requestId,target,plan,state) VALUES(?,?,?,?,?)')
        .run(scope,plan.requestId,plan.target,saved,'RESERVED');
      append(scope,'RESERVED');
    });
    owned.add(scope);
    return scope;
  }
  function record(scope,event){
    check(validScope(scope)&&owned.has(scope),'Deployment scope not owned');
    transaction(()=>{
      const prior=read(scope);
      check(next.get(prior)?.includes(event),'Invalid deployment transition');
      check(db.prepare('UPDATE main.deployments SET state=? WHERE scope=? AND state=?')
        .run(event,scope,prior).changes===1);
      append(scope,event);
    });
    if(!next.has(event))owned.delete(scope);
  }
  function status(scope){
    check(validScope(scope),'Invalid deployment scope');
    return transaction(()=>read(scope));
  }
  return Object.freeze({begin,record,status});
}
