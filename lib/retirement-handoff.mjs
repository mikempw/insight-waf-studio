// Server-internal, retirement only. The installed broker authenticates each
// reply. READY permits the original signature collection to begin, nothing else.
import {createHash} from 'node:crypto';
import {lstatSync,realpathSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as wait} from 'node:timers/promises';
import {incidentReview} from './incident-review.mjs';
import {inspectJournal} from './journal-integrity.mjs';

const check=ok=>{if(!ok)throw Error('Retirement handoff unconfirmed. Preserve both holds.')};
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const interval=500;
const handoffLimit=60000-10000; // Reserve the last ten seconds for existing disposition checks.

function identity(path){
 const st=lstatSync(path,{bigint:true});
 check(st.isFile()&&st.nlink===1n&&realpathSync(path)===path);
 return [st.dev,st.ino,st.ctimeNs,st.mtimeNs,st.size].join(':');
}

// Retain the same ordered history binding as the RC.58 comparison. Close the
// read transaction before any exchange or wait. Retirement rechecks under its
// own write transaction, including the signed scope and current writer lease.
function verifyJournal(path,original,policy,started){
 check(identity(path)===original);
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=0; PRAGMA query_only=ON; BEGIN');
  const state=inspectJournal(db);
  check(state.quarantined===2&&!state.controllerHolds&&!state.dispositions&&state.watermark<=started);
  check(!db.prepare('SELECT 1 FROM recovery_plans LIMIT 1').get());
  const trace=[['rehearsals','scope'],['rehearsal_events','seq'],['recovery_authorities','scope'],
   ['rehearsal_clock','singleton']].map(([table,order])=>db.prepare('SELECT * FROM '+table+' ORDER BY '+order).all());
  check(digest(trace)===policy.journalDigest);
  const held=trace[0].filter(row=>!['VERIFIED','RECOVERED_FAILURE','CANCELLED'].includes(row.state));
  check(held.length===2&&held.every(row=>row.state==='QUARANTINED')&&
   held[0].target!==held[1].target&&digest(held.map(row=>[row.target,row.scope]))===digest(policy.pair));
 }finally{db.close()}
 check(identity(path)===original);
}

export async function prepareDisposition(path,observation,inventory,channel,{clock=Date.now,sleep=wait}={}){
 const original=identity(path);
 const policy=structuredClone(channel.policy);
 check(typeof inventory==='string'&&/^[a-f0-9]{64}$/.test(inventory)&&inventory===policy.inventory);
 const sample=structuredClone(observation);
 check(!Object.hasOwn(sample,'decision')); // Historical reports are never handoff inputs.
 let last=0;
 function tick(){
  const now=clock();
  check(Number.isSafeInteger(now)&&now>=last&&now-sample.started<handoffLimit&&
   incidentReview(sample,null,null,now).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
  check(digest(channel.policy)===digest(policy)&&digest(observation)===digest(sample));
  return last=now;
 }
 tick();
 for(let attempt=0;attempt<handoffLimit/interval;attempt++){
  verifyJournal(path,original,policy,sample.started);
  tick();
  const reply=channel.exchange('prepare',{observation:structuredClone(sample),inventory});
  const received=tick();
  check(identity(path)===original);
  if(reply==='READY'){
   verifyJournal(path,original,policy,sample.started);
   tick();
   return 'READY';
  }
  // Only an explicitly authenticated waiting response permits another request.
  check(reply==='WAITING'&&received-sample.started+interval<handoffLimit);
  await sleep(interval);
  check(tick()>received);
 }
 throw Error('Retirement handoff timed out. Preserve both holds.');
}
