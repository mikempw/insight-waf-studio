import {randomBytes} from 'node:crypto';
const nonce=()=>randomBytes(24).toString('hex');
const terminal=new Set(['RETAINED','RESTORED','RECOVERED_FAILURE','NOT_SENT','UNCONFIRMED','CHECKED']);

// The local ledger owns authorization. A Temporal task has no credentials,
// receipt, proposal or authority to originate a new operation.
export function deliveryLedger(db,readStage){
 db.exec(`PRAGMA busy_timeout=3000;
 PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS controller(id TEXT PRIMARY KEY) STRICT;
 CREATE TABLE IF NOT EXISTS deliveries(
  id TEXT PRIMARY KEY, op TEXT NOT NULL, receipt TEXT, stage TEXT NOT NULL, created INTEGER NOT NULL
 ) STRICT;`);
 if(!db.prepare('SELECT id FROM controller').get())db.prepare('INSERT INTO controller VALUES(?)').run(nonce());
 const queue='studio-'+db.prepare('SELECT id FROM controller').get().id;
 const pending=new Map();
 const row=id=>db.prepare('SELECT * FROM deliveries WHERE id=?').get(id);
 function move(id,from,next){
  if(db.prepare('UPDATE deliveries SET stage=? WHERE id=? AND stage=?').run(next,id,from).changes!==1)
   throw Error('DELIVERY_CONFLICT');
 }
 function open(op,receipt,run){
  if(!['check','deploy','rollback'].includes(op)||typeof run!=='function'||
   (op!=='check'&&!/^[a-f0-9]{64}$/.test(receipt)))throw Error('DELIVERY_INPUT');
  const id='job-'+nonce();
  db.prepare("INSERT INTO deliveries VALUES(?,?,?,'QUEUED',?)").run(id,op,receipt,Date.now());
  const request={run,id};
  pending.set(id,request);
  return request;
 }
 async function dispatch(id){
  const entry=row(id),request=pending.get(id);
  if(!request||entry?.stage!=='QUEUED')return;
  // Consume before awaiting anything. Even duplicate task delivery cannot
  // enter the command adapter twice.
  move(id,'QUEUED','RUNNING');
  request.active=true;
  try{
   const result=await request.run();
   if(entry.op==='check'?result?.status!=='CHECKED':
    entry.op==='deploy'?!((result?.status==='RETAINED'&&result.receipt===entry.receipt)||result?.status==='RECOVERED_FAILURE'):
     !(result?.status==='RESTORED'&&result.receipt===entry.receipt))throw Error('DELIVERY_RESULT');
   move(id,'RUNNING',result.status);
   request.result=result;
  }catch(error){
   // Only the original HTTP caller may see a local error. Never serialize
   // adapter errors or a device response to Temporal.
   request.error=error;
  }finally{request.active=false;if(request.detach)pending.delete(id)}
 }
 function reconcile(id){
  const entry=row(id);
  if(!entry)return 'UNKNOWN';
  if(terminal.has(entry.stage))return entry.stage;
  if(pending.get(id)?.active)throw Error('WAIT');
  let next='NOT_SENT';
  if(entry.stage==='RUNNING'&&entry.op!=='check'){
   const stage=readStage(entry.receipt,entry.op,entry.created);
   if(stage==='RESTORED')next=entry.op==='rollback'?'RESTORED':'RECOVERED_FAILURE';
   else if(stage==='RETAINED')next=entry.op==='deploy'?'RETAINED':'NOT_SENT';
   else if(!['REVIEWED','SUPERSEDED','PREVIOUS'].includes(stage))next='UNCONFIRMED';
  }
  move(id,entry.stage,next);
  return next;
 }
 function release(id){
  const request=pending.get(id);
  if(!request)return;
  if(request.active){request.detach=true;return}
  pending.delete(id);
  if(row(id)?.stage==='QUEUED')move(id,'QUEUED','NOT_SENT');
 }
 function recover(){
  // Reopen only after exclusive controller ownership. Do not replay approvals.
  for(const {id} of db.prepare("SELECT id FROM deliveries WHERE stage IN ('QUEUED','RUNNING')").all())
   if(!pending.has(id))reconcile(id);
 }
 function latest(){
  const result=db.prepare("SELECT op,stage,created FROM deliveries WHERE op!='check' ORDER BY rowid DESC LIMIT 1").get();
  if(!result||!['deploy','rollback'].includes(result.op)||!['QUEUED','RUNNING',...terminal].includes(result.stage))return null;
  return {...result};
 }
 return {open,dispatch,reconcile,release,recover,latest,queue};
}
