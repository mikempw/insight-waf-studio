// Server-internal, single SQLite file on private local storage. Supply only
// authenticated canonical identities, canonical inventory IDs and trusted plans.
// Rehearsal records never authorize production. A lost owner leaves its lock
// in place for manual reconciliation. Never infer device state from a timeout.
import {randomBytes} from 'node:crypto';
import {pins,verifyRecovery} from './recovery-proof.mjs';
import {DatabaseSync} from 'node:sqlite';
import {readinessScope} from './rc47-readiness.mjs';

const transitions = new Map([
  ['STARTED', ['APPLYING','CANCELLED']],
  ['APPLYING', ['APPLIED','RESTORING']],
  ['APPLIED', ['PROBED','RESTORING']],
  ['PROBED', ['RESTORING']],
  ['RESTORING', ['RESTORED']],
  ['RESTORED', ['VERIFIED','RECOVERED_FAILURE']]
]);
export function allowedEvent(previous,event){
 if(!previous)return event==='APPROVED';
 if(previous==='APPROVED')return event==='STARTED'||event==='CANCELLED';
 if(previous==='QUARANTINED')return event==='RECOVERY_CONFIRMED';
 if(previous==='RECOVERY_CONFIRMED')return event==='RECOVERED_FAILURE';
 const next=transitions.get(previous);
 return !!next&&(event==='QUARANTINED'||next.includes(event));
}
export const journalSchema=`
      CREATE TABLE IF NOT EXISTS rehearsal_clock(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), watermark INTEGER NOT NULL
      ) STRICT;
      INSERT OR IGNORE INTO rehearsal_clock VALUES(1,0);
      CREATE TABLE IF NOT EXISTS rehearsals(
        scope TEXT PRIMARY KEY, target TEXT COLLATE NOCASE NOT NULL,
        author TEXT NOT NULL, reviewer TEXT NOT NULL,
        approved INTEGER NOT NULL, expires INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('APPROVED','STARTED','CANCELLED',
        'APPLYING','APPLIED','PROBED','RESTORING','RESTORED','VERIFIED','RECOVERED_FAILURE','QUARANTINED'))
      ) STRICT;
      CREATE TABLE IF NOT EXISTS recovery_authorities(
        scope TEXT PRIMARY KEY REFERENCES rehearsals(scope),
        observer TEXT NOT NULL, reviewerKey TEXT NOT NULL,
        challenge TEXT UNIQUE, held INTEGER, evidence TEXT
      ) STRICT;
      CREATE TABLE IF NOT EXISTS recovery_plans(
        scope TEXT PRIMARY KEY REFERENCES recovery_authorities(scope), plan TEXT NOT NULL
      ) STRICT;
      CREATE UNIQUE INDEX IF NOT EXISTS rehearsal_lock ON rehearsals(target)
        WHERE state NOT IN ('APPROVED','VERIFIED','RECOVERED_FAILURE','CANCELLED');
      CREATE TABLE IF NOT EXISTS rehearsal_events(
        seq INTEGER PRIMARY KEY, scope TEXT NOT NULL REFERENCES rehearsals(scope),
        event TEXT NOT NULL, at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS rehearsal_trace ON rehearsal_events(scope,seq);
`;
const validScope = s => typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
function check(value,message){
  if(!value) throw Error(message);
}
function key(plan){
  const scope=readinessScope(plan);
  check(validScope(scope),'Unsupported rehearsal plan');
  return scope;
}

// Validate before spreading. Copying first can erase hidden fields and
// nonstandard prototypes or invoke accessors before the scope check.
function scopedPlan(input){
  const scope=key(input);
  const plan=Object.freeze({...input});
  check(key(plan)===scope,'Unsupported rehearsal plan');
  return {plan,scope};
}

// A pending row alone is insufficient. Only the instance that took the
// lock can grant an attempt. Losing that instance requires reconciliation.
const capabilities=new WeakMap();
export function claimDispatch(journal,scope,op){
  const claim=capabilities.get(journal);
  check(claim&&validScope(scope)&&(op==='apply'||op==='inverse'),'Unsupported dispatch');
  claim(scope,op);
}

export function openJournal(path,{clock=Date.now,recoveryKeys,readFence}={}){
  const authorities=recoveryKeys===undefined?null:pins(recoveryKeys);
  const db=new DatabaseSync(path);
  const owned=new Map();
  try{
    db.exec(`
      PRAGMA busy_timeout=3000;
      PRAGMA foreign_keys=ON;
      PRAGMA synchronous=FULL;
      PRAGMA trusted_schema=OFF;
      ${journalSchema}
    `);
  }catch(e){db.close();throw e}

  function transaction(fn){
    db.exec('BEGIN IMMEDIATE');
    try{
      const at=clock();
      check(Number.isSafeInteger(at)&&at>0,'Invalid rehearsal clock');
      const last=db.prepare('SELECT at FROM rehearsal_events ORDER BY seq DESC LIMIT 1').get();
      check(!last||at>=last.at,'Rehearsal clock moved backward');
      const changed=db.prepare('UPDATE rehearsal_clock SET watermark=? WHERE watermark<=?').run(at,at);
      check(changed.changes===1,'Rehearsal clock moved backward');
      // Persist the observed time even for rejected requests. A clock step
      // after a rejected expiry check must not revive the approval.
      db.exec('SAVEPOINT mutation');
      let latest=at;
      const sample=()=>{
        const value=clock();
        check(Number.isSafeInteger(value)&&value>=latest,'Rehearsal clock moved backward');
        latest=value;
        return latest;
      };
      const persist=()=>{
        if(latest!==at)check(db.prepare('UPDATE rehearsal_clock SET watermark=? WHERE watermark=?')
          .run(latest,at).changes===1,'Clock watermark changed');
      };
      try{fn(at,sample)}
      catch(e){
        db.exec('ROLLBACK TO mutation; RELEASE mutation');
        persist();
        db.exec('COMMIT');
        throw e;
      }
      persist();
      db.exec('RELEASE mutation');
      db.exec('COMMIT');
    }catch(e){
      if(db.isTransaction) db.exec('ROLLBACK');
      throw e;
    }
  }
  function append(scope,event,at){
    db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,?)').run(scope,event,at);
  }
  function advance(scope,event,at){
    db.prepare('UPDATE rehearsals SET state=? WHERE scope=?').run(event,scope);
    append(scope,event,at);
  }
  function approval(scope){
    check(validScope(scope),'Invalid rehearsal scope');
    const row=db.prepare('SELECT reviewer,approved,expires,state FROM rehearsals WHERE scope=?').get(scope);
    return row?{scope,reviewer:row.reviewer,at:row.approved,expires:row.expires,
      consumed:row.state!=='APPROVED',purpose:'rehearsal'}:null;
  }
  function recoveryBoundary(target){
    return db.prepare(`SELECT MAX(at) AS boundary FROM rehearsal_events JOIN rehearsals USING(scope)
      WHERE target=? AND event='RECOVERY_CONFIRMED'`).get(target).boundary;
  }
  function requireCurrent(target,assessed,at){
    const boundary=recoveryBoundary(target);
    check(boundary===null||Number.isSafeInteger(assessed)&&assessed>boundary&&assessed<=at,
      'New assessment required after recovery');
  }
  // A pinned rehearsal must retain both the exact recoverable plan and
  // the approved public signers. Check under the same SQLite transaction
  // as the transition. Unpinned fixtures cannot consume pinned approvals.
  function requireRecovery(scope){
    const row=db.prepare(`SELECT r.target,r.author,a.scope pin,a.observer,a.reviewerKey,
      a.challenge,a.held,a.evidence,p.plan FROM rehearsals r
      LEFT JOIN recovery_authorities a ON a.scope=r.scope
      LEFT JOIN recovery_plans p ON p.scope=r.scope WHERE r.scope=?`).get(scope);
    if(!authorities&&!row.pin&&row.plan===null)return;
    check(authorities&&row.pin===scope&&row.observer===authorities[0]&&row.reviewerKey===authorities[1]&&
      row.challenge===null&&row.held===null&&row.evidence===null,'Recovery authority unavailable or changed');
    let saved;
    try{saved=JSON.parse(row.plan)}catch{}
    check(saved&&JSON.stringify(saved)===row.plan&&readinessScope(saved)===scope&&
      saved.author===row.author&&saved.target===row.target,'Recovery plan unavailable or changed');
  }
  const journal=Object.freeze({
    recoveryBoundary,
    recoveryPlan(scope){
      check(validScope(scope),'Invalid rehearsal scope');
      const row=db.prepare(`SELECT plan,target,author FROM recovery_plans JOIN rehearsals USING(scope)
        WHERE scope=? AND state='QUARANTINED'`).get(scope);
      if(!row)return null;
      const plan=JSON.parse(row.plan);
      check(key(plan)===scope&&plan.target===row.target&&plan.author===row.author,'Invalid recovery plan');
      return Object.freeze(plan);
    },
    approval,
    approve(input,reviewer,expires,assessed){
      const {plan,scope}=scopedPlan(input);
      check(typeof reviewer==='string' && /^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,126}$/.test(reviewer)
        && reviewer.toLowerCase()!==plan.author.toLowerCase(),'Independent reviewer required');
      transaction(at=>{
        requireCurrent(plan.target,assessed,at);
        check(Number.isSafeInteger(expires)&&expires>at&&expires-at<=600000,'Invalid approval lifetime');
        db.prepare("INSERT INTO rehearsals VALUES(?,?,?,?,?,?,'APPROVED')")
          .run(scope,plan.target,plan.author,reviewer,at,expires);
        if(authorities)db.prepare('INSERT INTO recovery_authorities(scope,observer,reviewerKey) VALUES(?,?,?)')
          .run(scope,...authorities);
        if(authorities)db.prepare('INSERT INTO recovery_plans VALUES(?,?)').run(scope,JSON.stringify(plan));
        append(scope,'APPROVED',at);
      });
      return scope;
    },
    begin(input,assessed){
      const {plan,scope}=scopedPlan(input);
      transaction(at=>{
        requireCurrent(plan.target,assessed,at);
        const r=approval(scope);
        check(r&&!r.consumed&&at<r.expires,'Fresh unused rehearsal approval required');
        requireRecovery(scope);
        advance(scope,'STARTED',at);
      });
      owned.set(scope,{forward:false,inverse:false});
      return scope;
    },
    record(scope,event,deadline=Number.MAX_SAFE_INTEGER){
      check(validScope(scope),'Invalid rehearsal scope');
      transaction(at=>{
        const r=db.prepare('SELECT state,expires FROM rehearsals WHERE scope=?').get(scope);
        const next=transitions.get(r?.state);
        check(next && (event==='QUARANTINED'||(owned.has(scope)&&next.includes(event))),
          'Invalid rehearsal transition or owner');
        if(event==='APPLYING') check(Number.isSafeInteger(deadline)&&at<deadline&&at<r.expires,'Rehearsal approval expired');
        if(event==='QUARANTINED'){
          db.prepare('UPDATE recovery_authorities SET challenge=?,held=? WHERE scope=? AND challenge IS NULL')
            .run(randomBytes(32).toString('hex'),at,scope);
        }
        if(event==='VERIFIED'||event==='RECOVERED_FAILURE')requireRecovery(scope);
        if(event==='VERIFIED'&&db.prepare('SELECT 1 FROM recovery_authorities WHERE scope=?').get(scope)){
          const lease=owned.get(scope);
          check(lease.forward&&lease.inverse,'Both dispatches required');
        }
        advance(scope,event,at);
      });
      if(event==='APPLYING')owned.get(scope).deadline=deadline;
      if(!transitions.has(event)) owned.delete(scope);
    },
    recoveryChallenge(scope){
      check(validScope(scope),'Invalid rehearsal scope');
      const row=db.prepare(`SELECT challenge,held FROM recovery_authorities JOIN rehearsals USING(scope)
        WHERE scope=? AND state='QUARANTINED' AND evidence IS NULL`).get(scope);
      return row?{...row}:null;
    },
    // The sole exit from a pinned quarantine. Never grant success or reuse
    // an approval issued before evidence of recovery was accepted.
    reconcile(plan,evidence){
      const {plan:p,scope}=scopedPlan(plan);
      transaction((at,sample)=>{
        const row=db.prepare(`SELECT * FROM recovery_authorities JOIN rehearsals USING(scope)
          WHERE scope=? AND state='QUARANTINED' AND evidence IS NULL`).get(scope);
        check(row&&row.challenge&&row.held>0,'No pinned recovery available');
        check(journal.recoveryPlan(scope),'No recorded recovery plan');
        const proof=verifyRecovery(p,row,evidence,at,readFence);
        db.prepare('UPDATE recovery_authorities SET evidence=? WHERE scope=?').run(proof,scope);
        for(const old of db.prepare("SELECT scope FROM rehearsals WHERE target=? AND state='APPROVED'").all(row.target))
          advance(old.scope,'CANCELLED',at);
        const end=sample();
        check(verifyRecovery(p,row,evidence,end,readFence)===proof,'Recovery fence changed');
        append(scope,'RECOVERY_CONFIRMED',end);
        advance(scope,'RECOVERED_FAILURE',end);
      });
      owned.delete(scope);
      return {scope,status:'RECOVERED_FAILURE',deploymentEnabled:false};
    },
    pending(){
      return db.prepare("SELECT scope,target,state FROM rehearsals WHERE state NOT IN ('APPROVED','VERIFIED','RECOVERED_FAILURE','CANCELLED') ORDER BY target").all()
        .map(row=>({...row}));
    },
    history(scope){
      check(validScope(scope),'Invalid rehearsal scope');
      return db.prepare('SELECT event,at FROM rehearsal_events WHERE scope=? ORDER BY seq').all(scope)
        .map(row=>({...row}));
    },
    close(){capabilities.delete(journal);owned.clear();db.close()}
  });
  capabilities.set(journal,(scope,op)=>{
    const lease=owned.get(scope);
    check(lease,'No active journal lease');
    transaction(at=>{
      const row=db.prepare('SELECT state,expires FROM rehearsals WHERE scope=?').get(scope);
      if(op==='apply'){
        check(row?.state==='APPLYING'&&!lease.forward&&at<row.expires&&at<lease.deadline,
          'Forward dispatch requires a fresh unused approval');
        requireRecovery(scope);
      }else{
        // Neither approval expiry nor damaged recovery records may prevent the armed inverse.
        check(row?.state==='RESTORING'&&lease.forward&&!lease.inverse,'Invalid recovery dispatch');
      }
    });
    if(op==='apply')lease.forward=true;
    else lease.inverse=true;
  });
  return journal;
}
