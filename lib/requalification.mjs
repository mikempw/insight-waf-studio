// Server-internal prospective review only. Never issue an execution capability.
// Supply the original archive and active trust from independent custody.
// No authority can be selected by an MCP argument or by a recovered database.
import {createHash,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual} from 'node:util';
import {auditDisposition} from './incident-audit.mjs';
import {incidentReview,exactFields} from './incident-review.mjs';
import {inspectJournal} from './journal-integrity.mjs';
import {pins} from './recovery-proof.mjs';

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function check(ok){if(!ok)throw Error('Requalification evidence rejected')}
function exact(obj,names){
 check(exactFields(obj,names.split(' ')));
}
function signed(key,text,sig){
 return typeof sig==='string'&&/^[a-f0-9]{128}$/.test(sig)&&verify(null,Buffer.from(text),key,Buffer.from(sig,'hex'));
}
function history(path,incident){
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
  const summary=inspectJournal(db);
  check(summary.quarantined===2&&!summary.controllerHolds);
  const trace=[['rehearsals','scope'],['rehearsal_events','seq'],['recovery_authorities','scope'],
   ['rehearsal_clock','singleton']].map(([table,order])=>db.prepare('SELECT * FROM '+table+' ORDER BY '+order).all());
  check(hash(trace)===incident);
  return summary;
 }finally{db.close()}
}
function baseline(context,now){
 exact(context,'observation anchor incident observations previous');
 const {observation:o,anchor,incident,observations,previous}=context;
 check(digest(anchor)&&digest(incident)&&Array.isArray(observations)&&observations.length===2&&
  observations.every(digest)&&new Set(observations).size===2);
 for(const sample of [previous,o]){
  const {challenge,evidence,started,finished}=sample;
  check(hash([challenge,anchor,incident,observations,started,finished])===evidence);
 }
 check(incidentReview(previous,undefined,undefined,previous.finished).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
 check(previous.finished<o.started&&previous.challenge!==o.challenge);
 check(incidentReview(o,undefined,undefined,now).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
}

// Sign only the fixed, review-only operation. The inventory digest covers the
// VM mapping, management MACs, SSH pin file hash and original device hashes.
export function reviewMessage(context,archive,trust,at){
 const {observation:o,anchor,incident,observations}=context;
 baseline(context,at);
 exact(trust,'epoch controller adapter since expires challenge evidence inventory journalDigest previousEvidence exclusive formerOwnersFenced independentCustody observer reviewer coordinator');
 check(trust.exclusive===true&&trust.formerOwnersFenced===true&&trust.independentCustody===true);
 const {epoch,controller,adapter,since,expires}=trust;
 const keys=pins(trust);
 const [coordinator]=pins({observer:trust.coordinator,reviewer:trust.observer});
 check(!keys.includes(coordinator));
 check([epoch,controller,adapter].every(digest)&&trust.challenge===o.challenge&&
  trust.previousEvidence===context.previous.evidence&&trust.inventory===anchor&&trust.journalDigest===incident&&trust.evidence===o.evidence);
 check(archive.trust.journalDigest===incident&&archive.recordedAt<since&&
  epoch!==archive.trust.activeEpoch&&o.challenge!==archive.trust.challenge&&
  o.evidence!==archive.trust.evidence);
 check([since,expires,at].every(Number.isSafeInteger)&&since>0&&since<=o.started&&
  o.finished<=at&&at<expires&&expires-since<=300000&&at-o.started<60000);
 return JSON.stringify(['rc64/review-only','ltm.pool.modify','17.5.1.6','0.0.25',
  archive.trust.pair,incident,archive.recordedAt,hash(archive.request.signature),
  anchor,observations,context.previous.evidence,o.challenge,o.evidence,o.started,o.finished,controller,adapter,
  epoch,since,expires,coordinator,...keys,'EXCLUSIVE_WRITER','PRIOR_OWNERS_FENCED','INDEPENDENT_CUSTODY','PRESERVE_BOTH_HOLDS']);
}

function validate(context,archive,trust,proof,now){
 const message=reviewMessage(context,archive,trust,now);
 verifyReviewProof(message,trust,proof,context.observation.finished,now);
 return message;
}

// Callers must already have checked the exact review message and scope.
export function verifyReviewProof(message,trust,proof,finished,now){
 exact(proof,'grant witness reviewedAt review');
 check(signed(trust.coordinator,message,proof.grant));
 const witness=JSON.stringify(['rc64/observe',hash(message),proof.grant]);
 check(signed(trust.observer,witness,proof.witness));
 check(Number.isSafeInteger(proof.reviewedAt)&&finished<=proof.reviewedAt&&proof.reviewedAt<=now);
 const review=JSON.stringify(['rc64/review',hash(witness),proof.witness,proof.reviewedAt,'REVIEW_ONLY']);
 check(signed(trust.reviewer,review,proof.review));
}

export function assessRequalification(path,context,{archive,readTrust,proof,collectProof,clock=Date.now}={}){
 const result=(reason,extra={})=>({status:reason?'HOLD':'READY_FOR_INDEPENDENT_REVIEW',reason,...extra,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 try{
  const start=clock();
  baseline(context,start);
  const summary=history(path,context.incident);
  check(summary.watermark<=context.observation.started);
  const counts={quarantines:summary.quarantined,dispositions:summary.dispositions};
  if(!summary.dispositions)return result('MISSING_SIGNED_DISPOSITION',counts);
  if(auditDisposition(path,archive,start).disposition!=='VERIFIED_ARCHIVE')return result('INVALID_ARCHIVE',counts);
  if(!readTrust||(!proof&&!collectProof))return result('MISSING_CURRENT_AUTHORITY',counts);
  const first=readTrust();
  let initial,checkedAt=start;
  if(collectProof){
   // Invoke the trusted broker only after checking the archive, pair and
   // current exclusive reservation. Never offer a general-purpose signer.
   check(!proof&&typeof collectProof==='function');
   const requestedAt=clock();
   check(requestedAt>=start);
   initial=reviewMessage(context,archive,first,requestedAt);
   proof=collectProof(initial);
   // A real review may finish later than the request. Recheck the live
   // lease against the original bytes before accepting a delayed reply.
   const active=readTrust();
   checkedAt=clock();
   check(checkedAt>=requestedAt&&validate(context,archive,active,proof,checkedAt)===initial);
  }else initial=validate(context,archive,first,proof,start);
  check(isDeepStrictEqual(history(path,context.incident),summary));
  const current=readTrust(),end=clock();
  check(end>=checkedAt&&validate(context,archive,current,proof,end)===initial);
  check(auditDisposition(path,archive,end).disposition==='VERIFIED_ARCHIVE');
  const finalTrust=readTrust(),final=clock();
  check(final>=end&&validate(context,archive,finalTrust,proof,final)===initial);
  return result(null,counts);
 }catch{return result('UNCONFIRMED_EVIDENCE')}
}
