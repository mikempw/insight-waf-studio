// Offline historical disposition only. Never unlock or replace an incident.
// readTrust must consult the trusted coordinator, including the active lease,
// the archived RC58 compareIncidents digest and both [target,scope] pairs
// sorted by scope. Never accept authority or a journal digest from a client.
import {createHash,verify} from 'node:crypto';
import {incidentReview} from './incident-review.mjs';
import {pins} from './recovery-proof.mjs';

function requireValid(ok){
 if(!ok)throw Error('Incident disposition unavailable');
}
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);

function journal(db,trust,started){
 const lock=db.prepare("SELECT type FROM main.sqlite_schema WHERE name='lab_controller'").get();
 requireValid(!lock||(lock.type==='table'&&!db.prepare('SELECT 1 FROM main.lab_controller LIMIT 1').get()));
 const trace=[['rehearsals','scope'],['rehearsal_events','seq'],
  ['recovery_authorities','scope'],['rehearsal_clock','singleton']]
  .map(([name,key])=>db.prepare('SELECT * FROM main.'+name+' ORDER BY '+key).all());
 const [trials,events,keys,clocks]=trace;
 requireValid(digest(trace)===trust.journalDigest&&clocks.length===1&&clocks[0].watermark<=started);
 requireValid(!db.prepare('SELECT 1 FROM main.recovery_plans LIMIT 1').get());
 const held=trials.filter(t=>!['VERIFIED','RECOVERED_FAILURE','CANCELLED'].includes(t.state));
 requireValid(held.length===2&&held[0].target!==held[1].target);
 const pair=held.map(({target,scope,state,author,reviewer})=>{
  requireValid(hash(target)&&hash(scope)&&state==='QUARANTINED'&&
   author==='fixture-operator'&&reviewer==='fixture-reviewer');
  const history=events.filter(e=>e.scope===scope);
  requireValid(history.map(e=>e.event).join(',')==='APPROVED,STARTED,APPLYING,QUARANTINED'&&
   history.length===4&&history.every((e,i)=>Number.isSafeInteger(e.at)&&e.at>0&&e.at<=started&&
   (!i||e.at>=history[i-1].at)));
  return [target,scope];
 });
 requireValid(keys.length===1&&held.some(t=>t.scope===keys[0].scope)&&
  keys[0].evidence===null&&hash(keys[0].challenge));
 requireValid(JSON.stringify(pair)===JSON.stringify(trust.pair));
 return pair;
}

// Signed bytes also retain the two original signatures and public keys so
// the disposition can be audited without retaining any private key material.
export function retirementPayload(db,{observation:o,attestation:a,decidedAt},trust,now=Date.now()){
 requireValid(incidentReview(o,trust,a,now).status==='REVIEWABLE');
 requireValid(Number.isSafeInteger(decidedAt)&&decidedAt>=a.reviewedAt&&decidedAt<=now);
 const pair=journal(db,trust,o.started);
 const keys=pins(trust);
 const [disposition]=pins({observer:trust.disposition,reviewer:trust.observer});
 requireValid(!keys.includes(disposition));
 return JSON.stringify(['rc59/dispose-empty-lab','RETIRED_UNVERIFIED',pair,trust.journalDigest,
  o.challenge,o.evidence,o.started,o.finished,a.epoch,a.since,a.expires,a.reviewedAt,
  a.fenceSignature,a.reviewSignature,...keys,disposition,decidedAt]);
}

export function recordRetirement(db,request,readTrust,clock=Date.now){
 const input=structuredClone(request);
 const {signature,observation,attestation}=input;
 requireValid(typeof signature==='string'&&/^[a-f0-9]{128}$/.test(signature));
 db.exec('BEGIN IMMEDIATE');
 try{
  const trust=readTrust(),start=clock();
  const payload=retirementPayload(db,input,trust,start);
  requireValid(verify(null,Buffer.from(payload),trust.disposition,Buffer.from(signature,'hex')));
  db.exec(`CREATE TABLE IF NOT EXISTS main.incident_retirements(
    pairDigest TEXT PRIMARY KEY, journalDigest TEXT UNIQUE NOT NULL,
    challenge TEXT UNIQUE NOT NULL, epoch TEXT UNIQUE NOT NULL,
    recordedAt INTEGER NOT NULL, payload TEXT NOT NULL, signature TEXT NOT NULL
   ) STRICT;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_replace BEFORE INSERT ON incident_retirements
    WHEN EXISTS(SELECT 1 FROM incident_retirements WHERE pairDigest=NEW.pairDigest
      OR journalDigest=NEW.journalDigest OR challenge=NEW.challenge OR epoch=NEW.epoch)
    BEGIN SELECT RAISE(ABORT,'Duplicate disposition'); END;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_update BEFORE UPDATE ON incident_retirements
    BEGIN SELECT RAISE(ABORT,'Immutable disposition'); END;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_delete BEFORE DELETE ON incident_retirements
    BEGIN SELECT RAISE(ABORT,'Immutable disposition'); END;`);
  const result=db.prepare('INSERT INTO main.incident_retirements VALUES(?,?,?,?,?,?,?)')
   .run(digest(trust.pair),trust.journalDigest,observation.challenge,attestation.epoch,start,payload,signature);
  requireValid(result.changes===1);
  const active=readTrust(),end=clock();
  requireValid(end>=start&&retirementPayload(db,input,active,end)===payload);
  const commitTime=clock();
  requireValid(Number.isSafeInteger(commitTime)&&commitTime>=end&&commitTime<attestation.expires&&commitTime-observation.started<60000);
  db.exec('COMMIT');
  return {status:'RETIRED_UNVERIFIED',historicalRecoveryVerified:false,
   reentryAuthorized:false,deploymentEnabled:false};
 }catch(e){
  if(db.isTransaction)db.exec('ROLLBACK');
  throw e;
 }
}
