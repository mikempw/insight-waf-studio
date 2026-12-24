// Runs on the independent host. The coordinator signs only typed, locally
// reconstructed RC75 bindings. Decision signatures come from separate custody.
import {createPublicKey,sign} from 'node:crypto';
import {lstatSync,realpathSync,openSync,closeSync,fsyncSync} from 'node:fs';
import {dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {exactFields,incidentReview} from './incident-review.mjs';
import {compareCandidate} from './disposition-broker.mjs';
import {compact,digest} from './authority-service.mjs';
import {validateReviewSample} from './authority-approvals.mjs';
import {validateEvidence} from './provider-evidence.mjs';

const check=ok=>{if(!ok)throw Error('Independent approval unavailable')};
const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
const fields=['inventory','journalDigest','pair'];
const leases=new Set(['preflight','check','window']);
const actions=new Set([...leases,'prepare','prepareReview','attest','decide','review']);

function fenceFor(record,hash){
 const grant=record.kind==='retirement'?record.request.attestation:record.window;
 const {epoch,since,expires}=grant;
 return {policy:hash,epoch,since,expires,exclusive:true,ownersFenced:true,independentCustody:true};
}

function validateKeys({policyBytes,bindings,key}){
 check(exactFields(bindings,fields));
 const {sha256}=compareCandidate(policyBytes,bindings);
 const policy=JSON.parse(policyBytes);
 check(key.type==='private'&&key.asymmetricKeyType==='ed25519'&&
  createPublicKey(key).export({format:'der',type:'spki'}).toString('base64')===policy.coordinator);
 return {policy,sha256};
}

const schema=[
 'CREATE TABLE issued(id TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT',
 'CREATE INDEX issued_at ON issued(at)',
 'CREATE TABLE windows(epoch TEXT PRIMARY KEY, binding TEXT NOT NULL, revoked INTEGER NOT NULL) STRICT',
 'CREATE TABLE enrollment(policy TEXT PRIMARY KEY) STRICT'
];
export function enrollProvider(options){
 const {sha256}=validateKeys(options);
 const {path}=options;
 check(realpathSync(dirname(path))===dirname(path));
 closeSync(openSync(path,'wx',0o600));
 const db=new DatabaseSync(path);
 try{
  db.exec('PRAGMA synchronous=FULL; BEGIN IMMEDIATE');
  for(const sql of schema)db.exec(sql);
  db.prepare('INSERT INTO enrollment VALUES(?)').run(sha256);
  db.exec('COMMIT');
 }finally{db.close()}
 const parent=openSync(dirname(path),'r');
 try{fsyncSync(parent)}finally{closeSync(parent)}
}

export function openProvider(options){
 const {policy,sha256}=validateKeys(options);
 const {path,key,readFence,readDecision,clock=Date.now}=options;
 const identity=lstatSync(path);
 const same=()=>{
  const st=lstatSync(path);
  check(realpathSync(path)===path&&st.dev===identity.dev&&st.ino===identity.ino&&st.uid===process.getuid()&&
   st.isFile()&&st.nlink===1&&(st.mode&0o7777)===0o600&&st.size>0);
 };
 same();
 const db=new DatabaseSync(path);
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA busy_timeout=0;');
  const definitions=db.prepare('SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid').all();
  check(digest(definitions.map(r=>r.sql))===digest(schema));
  const rows=db.prepare('SELECT policy FROM enrollment').all();
  check(rows.length===1&&rows[0].policy===sha256);
  check(db.prepare('PRAGMA integrity_check').get().integrity_check==='ok');
 }catch(error){db.close();throw error}
 // A lost custody sample ends the observed window even across a restart.
 const revoke=()=>db.exec('UPDATE windows SET revoked=1 WHERE revoked=0');
 const windowQuery=db.prepare('SELECT binding,revoked FROM windows WHERE epoch=?');
 function answer(raw){
  same();
  const wire=compact(raw);
  check(Array.isArray(wire)&&wire.length===5);
  const [scope,action,nonce,hash,data]=wire;
  check(scope==='rc75/provider'&&hash===sha256&&actions.has(action));
  check(leases.has(action)?uuid(nonce):nonce===null);
  let custodyLost=false;
  db.exec('BEGIN IMMEDIATE');
  try{
   let last=db.prepare('SELECT max(at) AS watermark FROM issued').get().watermark??0;
   function tick(){
    const now=clock();
    check(Number.isSafeInteger(now)&&now>0&&now>=last);
    return last=now;
   }
   const start=tick();
   let body,record;
   if(action==='prepare'||action==='prepareReview'){
    const review=action==='prepareReview';
    const {receipt,...proposal}=data;
    const {observation:o}=data;
    const inventory=policy.inventory;
    const fresh=()=>{
     if(review)return validateReviewSample(proposal,policy,receipt,tick());
     check(exactFields(data,['observation','inventory'])&&data.inventory===inventory&&
      incidentReview(o,null,null,tick()).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED'&&!Object.hasOwn(o,'decision'));
    };
    fresh();
    custodyLost=true;
    const {bytes,identity}=readFence();
    const fence=compact(bytes);
    const {epoch,since,expires}=fence;
    const expected={policy:hash,epoch,since,expires,exclusive:true,ownersFenced:true,independentCustody:true};
    check(typeof identity==='string'&&identity.length&&typeof epoch==='string'&&/^[a-f0-9]{64}$/.test(epoch)&&
     exactFields(fence,Object.keys(expected))&&Object.keys(expected).every(k=>expected[k]===fence[k])&&
     Number.isSafeInteger(since)&&Number.isSafeInteger(expires)&&since>0&&since<=(review?data.started:o.started)&&
     (!review||(epoch!==receipt.request.attestation.epoch&&since>receipt.recordedAt))&&
     expires>tick()&&expires-since<=300000);
    const pending='pending:'+digest([hash,identity,fence,data]);
    const known=windowQuery.get(epoch);
    check(!known||(!known.revoked&&(known.binding===pending||known.binding.startsWith('ready:'))));
    const sample=()=>{
     const current=readFence();
     check(current.identity===identity&&current.bytes.equals(bytes)&&tick()<expires);
     fresh();
     if(decision!==undefined)check(decision.equals(readDecision()));
    };
    const decision=readDecision();
    let binding=pending;
    if(decision!==undefined){
     const signed=compact(decision);
     if(review){
      validateEvidence('window',data.binding,policy,signed,tick());
      check(digest(signed.receipt)===digest(receipt));
     }else validateEvidence('attest',data,policy,signed,tick());
     check(digest(fenceFor(signed,hash))===digest(expected));
     binding='ready:'+digest([hash,identity,signed]);
    }
    check(!known||known.binding===pending||known.binding===binding);
    sample();
    options.publish(Buffer.from(JSON.stringify({schema:1,policy:hash,inventory,journalDigest:policy.journalDigest,
     pair:policy.pair,epoch,since,expires,...(review?
      {review:proposal,receiptDigest:digest(receipt)}:{observation:o})})));
    if(!known)revoke();
    db.prepare('INSERT OR REPLACE INTO windows VALUES(?,?,0)').run(epoch,binding);
    db.prepare('INSERT OR REPLACE INTO issued VALUES(?,?)').run('prepare:'+epoch,tick());
    sample();
    db.exec('COMMIT');
    sample();
    same();
    check(tick()-start<600);
    return Buffer.from(JSON.stringify(decision===undefined?'WAITING':'READY'));
   }
   function active(){
    custodyLost=true;
    const {bytes,identity}=readFence();
    check(typeof identity==='string'&&identity.length>0);
    const fence=compact(bytes);
    const current=compact(readDecision());
    if(record)check(digest(current)===digest(record));
    record=current;
    const expected=fenceFor(record,hash);
    check(exactFields(fence,Object.keys(expected))&&Object.keys(expected).every(k=>fence[k]===expected[k]));
    const now=tick();
    check(Number.isSafeInteger(fence.since)&&Number.isSafeInteger(fence.expires)&&
     fence.since>0&&fence.since<=now&&now<fence.expires&&fence.expires-fence.since<=300000);
    const binding=digest([hash,identity,record]);
    const known=windowQuery.get(fence.epoch);
    if(action==='attest'&&db.isTransaction&&!body){
     // A duplicate request under unchanged custody must not revoke a valid
     // lease, and a prior check cannot stand in for a prepared request.
     if(known?.binding===binding)custodyLost=false;
     check(known&&!known.revoked&&known.binding==='ready:'+binding);
     db.prepare('UPDATE windows SET binding=? WHERE epoch=?').run(binding,fence.epoch);
    }else if(action==='window'||action==='review'){
     check(known&&!known.revoked);
     if(action==='window'&&known.binding==='ready:'+binding&&db.isTransaction){
      db.prepare('UPDATE windows SET binding=? WHERE epoch=?').run(binding,fence.epoch);
     }else check(known.binding===binding);
    }else if(known)check(!known.revoked&&binding===known.binding);
    else{
     check(db.isTransaction);
     revoke();
     db.prepare('INSERT INTO windows VALUES(?,?,0)').run(fence.epoch,binding);
    }
    custodyLost=false;
    return validateEvidence(action,data,policy,record,now);
   }
   if(action==='preflight'){
    check(exactFields(data,fields)&&fields.every(k=>digest(data[k])===digest(policy[k])));
    body='BOUND';
   }else body=active();
   const id=nonce??digest([action,fenceFor(record,hash).epoch]);
   db.prepare('INSERT INTO issued VALUES(?,?)').run(id,tick());
   let reply=body;
   if(nonce){
    const at=tick();
    const msg=['rc75/lease',action,nonce,hash,digest(data),body,at];
    const signature=sign(null,Buffer.from(JSON.stringify(msg)),key).toString('hex');
    reply={body,at,nonce,signature};
   }
   const output=Buffer.from(JSON.stringify(reply));
   check(output.length<=32768);
   if(record)check(digest(active())===digest(body));
   db.prepare('UPDATE issued SET at=? WHERE id=?').run(tick(),id);
   db.exec('COMMIT');
   // Refuse a response if the writer lease was lost while persisting the
   // nonce. A lost decision is never regenerated automatically.
   if(record)check(digest(active())===digest(body));
   check(tick()-start<600);
   same();
   return output;
  }catch(error){
   if(db.isTransaction)db.exec('ROLLBACK');
   if(custodyLost)revoke();
   throw error;
  }
 }
 return {answer,close:()=>db.close()};
}
