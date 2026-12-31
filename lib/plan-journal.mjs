// Share the original operator's lock and history. A retained plan can be
// covered only by a successor whose exact pre-image is the retained state.
import {randomBytes} from 'node:crypto';
import {udp107} from './udp107-inventory.mjs';
import {attachment107} from './attachment107-qualification.mjs';
import {ldap107,wafGraph107,wafSignature107} from '../public/ve-scope107.mjs';
import {ledger} from './live-priority.mjs';
import {requirePlan as check} from './verified-plan.mjs';

export function planJournal(db){
 const original=ledger(db);
 const atomic=work=>{
  db.exec('BEGIN IMMEDIATE');
  try{const value=work();db.exec('COMMIT');return value}
  catch(e){if(db.isTransaction)db.exec('ROLLBACK');throw e}
 };
 const event=(id,stage)=>db.prepare('INSERT INTO history VALUES(?,?,?)').run(id,stage,Date.now());
 const current=target=>db.prepare("SELECT * FROM changes WHERE target=? AND stage IN ('DISPATCHING','RETAINED','RESTORING')").get(target);
 function top(plan){
  const row=current(plan.target);
  if(!row)return null;
  // Detaching advances qa_vip metadata. An older retained plan would
  // still expect the earlier raw snapshot and could no longer roll back.
  check(plan.change!==attachment107.command,'PENDING');
  const p=JSON.parse(row.plan);
  check(plan.change!==ldap107.change&&p.change!==ldap107.change,'PENDING');
  check(plan.change!==wafSignature107.change&&p.change!==wafSignature107.change,'PENDING');
  check(plan.change!==wafGraph107.change&&p.change!==wafGraph107.change,'PENDING');
  // This GTM autosave is qualified only as an isolated, unstacked change.
  check(plan.change!==udp107.change&&p.change!==udp107.change,'PENDING');
  check(row.stage==='RETAINED'&&p.kind===plan.kind&&p.actor===plan.actor&&p.boot===plan.boot&&
   p.changed===plan.original,'PENDING');
  return row.id;
 }
 const update=(id,from,to)=>{
  check(db.prepare('UPDATE changes SET stage=? WHERE id=? AND stage=?').run(to,id,from).changes===1,'CONSUMED');
  event(id,to);
 };
 db.exec('CREATE TABLE IF NOT EXISTS previous_plan(id TEXT PRIMARY KEY,previous TEXT) STRICT');
 return {
  current,read:original.read,
  issue(plan){
   return atomic(()=>{
    const parent=top(plan),id=randomBytes(32).toString('hex');
    db.prepare('INSERT INTO changes VALUES(?,?,?,?,?)').run(id,plan.target,JSON.stringify(plan),'REVIEWED',Date.now());
    db.prepare('INSERT INTO previous_plan VALUES(?,?)').run(id,parent);
    event(id,'REVIEWED');
    return id;
   });
  },
  move(id,from,to){
   if(to==='RESTORING')return original.move(id,from,to);
   atomic(()=>{
    const row=original.read(id);
    check(row?.stage===from,'CONSUMED');
    const plan=JSON.parse(row.plan);
    const parent=db.prepare('SELECT previous FROM previous_plan WHERE id=?').get(id)?.previous??null;
    if(from==='REVIEWED'&&to==='DISPATCHING'){
     check(row.created<=Date.now()&&Date.now()-row.created<300000,'EXPIRED');
     check(top(plan)===parent,'DRIFT');
     db.prepare("UPDATE changes SET stage='SUPERSEDED' WHERE target=? AND stage='REVIEWED' AND id<>?").run(row.target,id);
     if(parent)update(parent,'RETAINED','COVERED');
    }else check((from==='DISPATCHING'&&to==='RETAINED')||(from==='RESTORING'&&to==='RESTORED'),'INVALID_TRANSITION');
    update(id,from,to);
    if(to==='RESTORED'&&parent)update(parent,'COVERED','RETAINED');
   });
  }
 };
}
