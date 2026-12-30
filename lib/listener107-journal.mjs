// Private row-29 rehearsal journal. No dispatch, shell, credential, recovery
// approval or deployment route. The trusted caller owns the same exclusive
// management reservation as the guest. Before reconciling it MUST fence all
// prior channels, establish a quiet state and independently validate the
// complete current inventory. A hash alone does not establish ownership.
// The baseline and every checksum cover the full running, network and saved
// state under the same scope. The caller verifies asynchronous GTM persistence
// and DNS absence before settle. Never feed these methods browser assertions.
import {createHash,randomBytes} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {ledger} from './live-priority.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const random=()=>randomBytes(32).toString('hex');
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const check=(ok,why='LISTENER_JOURNAL')=>{if(!ok)throw Error(why)};
const kind='listener107-journal-v1';
const proposal='3757545105bf0a797a7f87503ae31f593375bd03b206937bb2ef7309b4b9cc70';
const inverse='da4e513a91229ee3fe44a58136d9debc4b48496ed2e9fd4f063d3316a9652ae0';
const forward=['NETWORK','FALLBACK','LISTEN'];
const reverse=['UNNETWORK','UNFALLBACK','UNLISTEN'];
const batches=new Map([
 ['NETWORK','f74322f06100e6b57bd90b71747354f695dbd73e1d9e50c7480ef1a6820625f3'],
 ['FALLBACK','afc92449afc4e97f08bfc14cababe2349dedce8fe59afbc445b279ea8ee86e3a'],
 ['LISTEN','89e4704f5116c86b8c3db777da964ca6c865dad67ed52c02e439d6436debbe14'],
 ['UNLISTEN','fafe4a6504229343cad0b1d453c0aaae15d19ceb92e14fc667f94feef024df5b'],
 ['UNFALLBACK','9bd4ea925ca37605169fa9dfefcd81bd934cc22796a93248580777d0ce0d00bf'],
 ['UNNETWORK','e9fc14e79fff1b10e149d575b389895500307cb29b58458697a7d690bbe9b689']
]);
export function listenerBatch107(phase){
 check(arguments.length===1&&batches.has(phase),'LISTENER_PHASE');
 return batches.get(phase);
}
function identity(input){
 const fields=['grant','target','actor','boot','baseline'];
 check(input&&Object.getPrototypeOf(input)===Object.prototype&&
  same(Reflect.ownKeys(input).sort(),[...fields].sort()),'LISTENER_BINDING');
 const ref=Object.fromEntries(fields.map(k=>[k,input[k]]));
 check(Object.values(ref).every(hex),'LISTENER_BINDING');
 return ref;
}
function view(s){
 const depth=s.stack.length-1,current=s.stack[depth],pending=s.pending?.phase??null;
 const state=s.closed?'RESTORED':pending?'UNCERTAIN':
  s.recover?(depth?'RECOVERY_ONLY':'AWAITING_CLEANUP'):'CONFIRMED';
 return Object.freeze({state,depth,current,pending,
  next:!pending&&!s.recover?forward[depth]??null:null,
  reverse:!pending&&depth?reverse[depth-1]:null});
}
function reduce(s,e){
 const {depth,current,next,reverse:back}=view(s);
 check(!s.closed&&hex(e.checksum),'LISTENER_CLOSED');
 if(e.action==='PREPARE'){
  check(!s.pending&&batches.has(e.phase)&&(e.phase===next||e.phase===back),'LISTENER_PHASE');
  check(e.batch===listenerBatch107(e.phase)&&hex(e.token)&&e.checksum===current,'LISTENER_DRIFT');
  if(e.phase===back)s.recover=true;
  s.pending={phase:e.phase,token:e.token};
  return;
 }
 if(e.action==='UNCERTAIN'){
  check(s.pending?.token&&current===e.checksum,'LISTENER_UNCERTAIN');
  s.pending.token=null;
  return;
 }
 if(e.action==='CONFIRM'){
  check(s.pending?.token,'LISTENER_UNCERTAIN');
  if(s.recover){
   check(depth>0&&s.stack[depth-1]===e.checksum,'LISTENER_DRIFT');
   s.stack.pop();
  }else{
   check(!s.stack.includes(e.checksum),'LISTENER_DRIFT');
   s.stack.push(e.checksum);
  }
  s.pending=null;
  return;
 }
 if(e.action==='RECONCILE'){
  // A crashed forward write has no trusted after-image. Never adopt a new
  // hash from the caller. An interrupted inverse may match a prior capture.
  if(current!==e.checksum){
   check(s.pending&&s.recover&&depth>0&&s.stack[depth-1]===e.checksum,'LISTENER_DRIFT');
   s.stack.pop();
  }
  s.pending=null;s.recover=true;
  return;
 }
 check(e.action==='SETTLE'&&!s.pending&&s.recover&&depth===0&&current===e.checksum,'LISTENER_CLEANUP');
 s.closed=true;
}
const stage=s=>s.closed?'RESTORED':s.recover?'RESTORING':'DISPATCHING';
const seed=(id,ref)=>hash(JSON.stringify([kind,id,ref,proposal,inverse,[...batches]]));
const digest=(head,seq,text)=>hash(JSON.stringify([head,seq,text]));

export function listenerJournal107(db){
 check(arguments.length===1&&!db.isTransaction);
 const existing=ledger(db),issued=new Map(),origin=new Set();
 db.exec('CREATE TABLE IF NOT EXISTS listener107_grants(id TEXT PRIMARY KEY,grant_digest TEXT NOT NULL UNIQUE) STRICT;'+
  'CREATE TABLE IF NOT EXISTS listener107_events(id TEXT NOT NULL,seq INTEGER NOT NULL,entry TEXT NOT NULL,'+
  'digest TEXT NOT NULL,PRIMARY KEY(id,seq)) STRICT;');
 function atomic(work){
  check(!db.isTransaction&&db.prepare('PRAGMA synchronous').get().synchronous>=2&&
   ['delete','truncate','persist','wal',...(db.location()===null?['memory']:[])].includes(
    db.prepare('PRAGMA journal_mode').get().journal_mode),'LISTENER_DURABILITY');
  db.exec('BEGIN IMMEDIATE');
  try{const result=work();db.exec('COMMIT');return result}
  catch(e){if(db.isTransaction)db.exec('ROLLBACK');throw e}
 }
 const history=(id,status)=>db.prepare('INSERT INTO history VALUES(?,?,?)').run(id,status,Date.now());
 const data=(ref,head)=>JSON.stringify({kind,...ref,proposal,inverse,head});
 function read(id){
  check(hex(id));
  const row=existing.read(id);
  check(row&&row.plan.length<=2048);
  const {grant,target,actor,boot,baseline}=JSON.parse(row.plan);
  const ref=identity({grant,target,actor,boot,baseline});
  check(row.target===target&&db.prepare('SELECT grant_digest FROM listener107_grants WHERE id=?').get(id)?.grant_digest===grant);
  const s={stack:[baseline],pending:null,closed:false,recover:false};
  let seq=0,head=seed(id,ref);
  for(const item of db.prepare('SELECT seq,entry,digest FROM listener107_events WHERE id=? ORDER BY seq').iterate(id)){
   check(item.entry.length<=1024&&item.seq===++seq&&item.digest===digest(head,seq,item.entry));
   head=item.digest;
   reduce(s,JSON.parse(item.entry));
  }
  check(row.plan===data(ref,head)&&row.stage===stage(s));
  return {s,head,seq,ref};
 }
 function append(id,binding,event,token){
  return atomic(()=>{
   const {s,head,seq,ref}=read(id);
   check(same(identity(binding),ref),'LISTENER_BINDING');
   // inspect() describes the persisted plan, not an authorization. The
   // process that created it may advance a confirmed prefix. After a
   // restart only recovery is possible, even if the old binding is known.
   if(event.action==='PREPARE'&&forward.includes(event.phase))
    check(origin.has(id),'LISTENER_RECOVERY_ONLY');
   if(['UNCERTAIN','CONFIRM'].includes(event.action)){
    check(hex(token)&&issued.get(id)===token&&s.pending?.token===hash(token),'LISTENER_TOKEN');
    // A drifted or failed confirmation cannot be retried with another hash.
    // Even an abort after this point leaves the original intent unresolved.
    issued.delete(id);
    if(event.action==='UNCERTAIN')event.checksum=view(s).current;
   }
   const old=stage(s);
   reduce(s,event);
   const text=JSON.stringify({...event,at:Date.now()}),next=digest(head,seq+1,text);
   db.prepare('INSERT INTO listener107_events VALUES(?,?,?,?)').run(id,seq+1,text,next);
   check(db.prepare('UPDATE changes SET stage=?,plan=? WHERE id=? AND stage=?').run(
    stage(s),data(ref,next),id,old).changes===1);
   if(stage(s)!==old)history(id,stage(s));
   return view(s);
  });
 }
 return Object.freeze({
  create(binding){
   check(arguments.length===1);
   const ref=identity(binding),id=random();
   atomic(()=>{
    check(!db.prepare("SELECT 1 FROM changes WHERE target=? AND stage IN ('DISPATCHING','RETAINED','RESTORING')").get(ref.target),'PENDING');
    check(!db.prepare('SELECT 1 FROM listener107_grants WHERE grant_digest=?').get(ref.grant),'LISTENER_CONSUMED');
    db.prepare('INSERT INTO listener107_grants VALUES(?,?)').run(id,ref.grant);
    db.prepare('INSERT INTO changes VALUES(?,?,?,?,?)').run(id,ref.target,data(ref,seed(id,ref)),'DISPATCHING',Date.now());
    history(id,'DISPATCHING');
   });
   origin.add(id);
   return id;
  },
  inspect(id){check(arguments.length===1);return atomic(()=>view(read(id).s))},
  prepare(id,binding,phase,before){
   check(arguments.length===4);
   const token=random();
   append(id,binding,{action:'PREPARE',phase,batch:listenerBatch107(phase),checksum:before,token:hash(token)});
   // Commit the intent before returning a process-local token. An abandoned
   // intent cannot be replayed or confirmed by a replacement process.
   issued.set(id,token);
   return token;
  },
  confirm(id,binding,token,after){
   check(arguments.length===4);
   return append(id,binding,{action:'CONFIRM',checksum:after},token);
  },
  uncertain(id,binding,token){
   check(arguments.length===3);
   return append(id,binding,{action:'UNCERTAIN'},token);
  },
  reconcile(id,binding,fresh){
   check(arguments.length===3);
   const result=append(id,binding,{action:'RECONCILE',checksum:fresh});
   issued.delete(id);
   return result;
  },
  settle(id,binding,fresh){
   check(arguments.length===3);
   const result=append(id,binding,{action:'SETTLE',checksum:fresh});
   origin.delete(id);
   return result;
  }
 });
}
