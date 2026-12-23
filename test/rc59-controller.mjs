// One private journal per attended Linux controller. No expiry or takeover.
// Inspection holds SQLite's writer slot. Mutations need nested transactions,
// so their intent is committed before setup and survives an abrupt exit.
import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {lstatSync} from 'node:fs';
import {assertLabClear,labJournal,isInspection} from './rc57-authority.mjs';

const occupied='Lab controller busy or interrupted. No device change attempted.';
function check(value){if(!value)throw Error(occupied)}
export async function guardedOperation(path,operation,work){
 const inspect=isInspection(operation);
 const before=lstatSync(path);
 check(before.isFile()&&before.nlink===1);
 const db=new DatabaseSync(path);
 const owner=randomUUID();
 function same(){
  const after=lstatSync(path);
  check(after.nlink===1&&before.ino===after.ino&&before.dev===after.dev);
 }
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA busy_timeout=0;');
  try{db.exec('BEGIN IMMEDIATE')}catch{throw Error(occupied)}
  same();
  const hasLock=db.prepare("SELECT 1 FROM sqlite_schema WHERE name='lab_controller'").get();
  if(hasLock)check(!db.prepare('SELECT 1 FROM lab_controller LIMIT 1').get());
  if(!inspect){
   assertLabClear(db);
   db.exec(`CREATE TABLE IF NOT EXISTS lab_controller(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner TEXT NOT NULL, operation TEXT NOT NULL,
    started INTEGER NOT NULL
   ) STRICT`);
   db.prepare('INSERT INTO lab_controller VALUES(1,?,?,?)').run(owner,operation,Date.now());
   db.exec('COMMIT');
  }
  const result=await work();
  same();
  if(!inspect){
   // The fixed runner returns only after verified teardown. Unconfirmed
   // responses or exceptions leave a durable incident, never a timed retry.
   if(!['OBSERVED','INSPECTED'].includes(result?.result))return result;
   db.exec('BEGIN IMMEDIATE');
   same();
   check(db.prepare('DELETE FROM lab_controller WHERE singleton=1 AND owner=? AND operation=?')
    .run(owner,operation).changes===1);
  }
  db.exec('COMMIT');
  return result;
 }finally{
  if(db.isTransaction)db.exec('ROLLBACK');
  db.close();
 }
}
export const runLabOperation=(operation,work)=>guardedOperation(labJournal(),operation,work);

