import {inspectRecordedRecovery} from './recovery-proof.mjs';
import {DatabaseSync} from 'node:sqlite';
import {controllerSchema,retirementSchema} from './journal-extensions.mjs';
import {journalSchema,allowedEvent} from './execution-journal.mjs';

function check(ok){if(!ok)throw Error('Journal integrity check failed')}
function schema(db){
 return db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name").all();
}
function reference(){
 const model=new DatabaseSync(':memory:');
 try{
  model.exec(journalSchema);
  const required={core:schema(model),extensions:[]};
  for(const ddl of [controllerSchema,retirementSchema]){
   const before=new Set(schema(model).map(x=>x.name));
   model.exec(ddl);
   required.extensions.push(schema(model).filter(x=>!before.has(x.name)));
  }
  return required;
 }finally{model.close()}
}
const required=reference();
export function inspectJournal(db){
 check(db.isTransaction);

 check(db.prepare('PRAGMA journal_mode').get().journal_mode==='delete');
 const actual=schema(db);
 const expected=[...required.core];
 // Extensions are optional, but each present group must be complete.
 for(const group of required.extensions){
  if(group.some(item=>actual.some(x=>x.name===item.name)))expected.push(...group);
 }
 check(actual.length===expected.length);
 for(const item of expected)check(actual.some(x=>x.type===item.type&&x.name===item.name&&
  x.sql?.replaceAll('\r\n','\n')===item.sql?.replaceAll('\r\n','\n')));
 const integrity=db.prepare('PRAGMA integrity_check').all();
 check(integrity.length===1&&integrity[0].integrity_check==='ok');
 check(!db.prepare('PRAGMA foreign_key_check').get());
 const watermark=db.prepare('SELECT watermark FROM rehearsal_clock WHERE singleton=1').get().watermark;
 check(Number.isSafeInteger(watermark)&&watermark>=0);
 check(!db.prepare(`SELECT 1 FROM rehearsals r WHERE r.state IS NOT
  (SELECT event FROM rehearsal_events WHERE scope=r.scope ORDER BY seq DESC LIMIT 1)`).get());
 check(!db.prepare(`SELECT 1 FROM (
  SELECT seq,at,event,row_number() OVER (ORDER BY seq) AS expected,
    lag(at,1,0) OVER (ORDER BY seq) AS prior,
    row_number() OVER (PARTITION BY scope ORDER BY seq) AS position
  FROM rehearsal_events)
  WHERE seq<>expected OR at<=0 OR at<prior OR at>? OR (position=1)<>(event='APPROVED')`).get(watermark));
 for(const row of db.prepare(`SELECT event,lag(event) OVER (PARTITION BY scope ORDER BY seq) AS prior
    FROM rehearsal_events`).iterate())check(allowedEvent(row.prior,row.event));
 check(!db.prepare(`SELECT 1 FROM rehearsals r JOIN rehearsal_events e USING(scope)
  WHERE (e.event='APPROVED' AND (r.approved<>e.at OR r.expires<=e.at))
     OR (e.event IN ('STARTED','APPLYING') AND e.at>=r.expires)`).get());
 check(!db.prepare(`SELECT 1 FROM rehearsal_events e LEFT JOIN recovery_authorities a USING(scope)
   WHERE e.event='RECOVERY_CONFIRMED' AND (a.scope IS NULL OR a.observer=a.reviewerKey
    OR a.held IS NULL OR a.held>e.at OR a.challenge IS NULL OR a.evidence IS NULL)`).get());
 for(const row of db.prepare(`SELECT r.*,a.observer,a.reviewerKey,a.challenge,a.held,a.evidence,
  p.plan,e.at AS confirmed,q.at AS quarantined FROM recovery_authorities a
  JOIN rehearsals r USING(scope) LEFT JOIN recovery_plans p USING(scope)
  LEFT JOIN rehearsal_events e ON e.scope=a.scope AND e.event='RECOVERY_CONFIRMED'
  LEFT JOIN rehearsal_events q ON q.scope=a.scope AND q.event='QUARANTINED'
  WHERE a.evidence IS NOT NULL OR e.at IS NOT NULL`).iterate()){
  check(row.quarantined===row.held&&row.confirmed!==null);
  inspectRecordedRecovery(row);
 }
 const count=table=>db.prepare('SELECT COUNT(*) n FROM '+table).get().n;
 const optional=table=>actual.some(x=>x.name===table)?count(table):0;
 return {watermark,rehearsals:count('rehearsals'),events:count('rehearsal_events'),
  quarantined:db.prepare("SELECT count(*) n FROM rehearsals WHERE state='QUARANTINED'").get().n,
  controllerHolds:optional('lab_controller'),dispositions:optional('incident_retirements')};
}
