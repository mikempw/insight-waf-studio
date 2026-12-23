// A local proxy for independently managed signing and fencing services.
// Only externally pinned public keys are handled here.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash,createPublicKey,randomUUID,verify} from 'node:crypto';
import {lstatSync,realpathSync,readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {exactFields,incidentReview} from './incident-review.mjs';
import {recordRetirement,retirementPayload,verifyRetirementJournal} from './incident-retirement.mjs';
import {auditDisposition} from './incident-audit.mjs';
import {inspectJournal} from './journal-integrity.mjs';

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const wire=fileURLToPath(new URL('../scripts/authority-exchange.mjs',import.meta.url));
const directory='/etc/insight-studio';
const endpoint='/run/insight-studio/disposition.sock';
const check=ok=>{if(!ok)throw Error('Unconfirmed disposition authority')};
function strictJson(raw){
 const obj=JSON.parse(raw);
 check(JSON.stringify(obj)===raw);
 return obj;
}
function pin(text){
 check(typeof text==='string'&&text.length===60);
 const key=createPublicKey({key:Buffer.from(text,'base64'),format:'der',type:'spki'});
 check(key.asymmetricKeyType==='ed25519'&&key.export({format:'der',type:'spki'}).toString('base64')===text);
 return key;
}
function checkedPolicy(policy){
 check(exactFields(policy,['inventory','journalDigest','pair','observer','reviewer','disposition','broker','coordinator']));
 check(digest(policy.inventory)&&digest(policy.journalDigest)&&Array.isArray(policy.pair)&&policy.pair.length===2);
 for(const p of policy.pair)check(Array.isArray(p)&&p.length===2&&p.every(digest));
 check(policy.pair[0][0]!==policy.pair[1][0]&&policy.pair[0][1]<policy.pair[1][1]);
 const keys=['observer','reviewer','disposition','broker','coordinator'];
 check(new Set(keys.map(k=>policy[k])).size===5);
 return Object.fromEntries(keys.map(k=>[k,pin(policy[k])]));
}
// Use the identical wire format for offline administrator checks and
// installation. The policy digest covers property order.
function parsePolicy(bytes){
 check(Buffer.isBuffer(bytes)&&bytes.length<=4096);
 const policy=strictJson(bytes.toString('utf8').replace(/\n$/,''));
 checkedPolicy(policy);
 check(Object.keys(policy).join(',')==='inventory,journalDigest,pair,observer,reviewer,disposition,broker,coordinator');
 return policy;
}
export function checkPolicyFile(bytes){
 return {status:'FORMAT_ONLY',sha256:hash(parsePolicy(bytes)),authorityVerified:false,deploymentEnabled:false};
}
// Match the original controller bindings without installing keys or contacting a signer.
export function compareCandidate(bytes,{inventory,journalDigest,pair}){
 const policy=parsePolicy(bytes);
 check(policy.inventory===inventory&&policy.journalDigest===journalDigest&&
  JSON.stringify(policy.pair)===JSON.stringify(pair));
 return {status:'BINDINGS_MATCH_ONLY',sha256:hash(policy),authorityVerified:false,deploymentEnabled:false};
}
function installedPolicy(){
 const file=directory+'/disposition.json';
 for(const path of [directory,file,'/run/insight-studio',endpoint]){
  const st=lstatSync(path);
  check(realpathSync(path)===path&&st.uid===0);
  if(path===endpoint)check(st.isSocket()&&!(st.mode&7));
  else check(!(st.mode&0o022)&&(path===file?st.isFile()&&st.nlink===1&&st.size<=4096:st.isDirectory()));
 }
 return parsePolicy(readFileSync(file));
}
export function installedBroker(){
 const original=installedPolicy(),expected=hash(original);
 const channel=broker(original,endpoint);
 return {...channel,installed:true,exchange(action,data){
  check(hash(installedPolicy())===expected);
  const result=channel.exchange(action,data);
  check(hash(installedPolicy())===expected);
  return result;
 }};
}
export function broker(settings,path){
 const policy=structuredClone(settings),keys=checkedPolicy(policy);
 function exchange(action,data){
  const nonce=randomUUID();
  const message=['rc65/disposition',action,nonce,hash(policy),data];
  const response=spawnSync(process.execPath,[wire,path],{input:JSON.stringify(message),
   encoding:'utf8',timeout:5000,maxBuffer:32768,env:{},stdio:['pipe','pipe','ignore']});
  check(response.status===0);
  const envelope=strictJson(response.stdout);
  check(exactFields(envelope,['body','signature'])&&typeof envelope.signature==='string'&&/^[0-9a-f]{128}$/.test(envelope.signature));
  check(verify(null,Buffer.from(JSON.stringify(['rc65/reply',hash(message),envelope.body])),
   keys.broker,Buffer.from(envelope.signature,'hex')));
  return envelope.body;
 }
 return {policy,keys,exchange};
}

export function disposition(path,observation,inventory,channel,clock=Date.now){
 const {policy,keys,exchange}=channel;
 check(inventory===policy.inventory&&incidentReview(observation,null,null,clock()).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED'&&
  !Object.hasOwn(observation,'decision'));
 const before=lstatSync(path);
 const same=()=>{
  const current=lstatSync(path);
  check(current.isFile()&&current.nlink===1&&realpathSync(path)===path&&
   current.dev===before.dev&&current.ino===before.ino);
 };
 same();
 const db=new DatabaseSync(path);
 let archive;
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=0; PRAGMA synchronous=FULL; BEGIN');
  const summary=inspectJournal(db);
  check(!summary.controllerHolds&&!summary.dispositions&&summary.quarantined===2);
  // A replaced pair or trace must fail before requesting any signature.
  verifyRetirementJournal(db,policy,observation.started);
  db.exec('COMMIT');
  const intent=exchange('attest',{observation,inventory});
  check(exactFields(intent,['attestation','decidedAt']));
  const request={observation,...intent};
  const trust={...keys,pair:policy.pair,journalDigest:policy.journalDigest,
   challenge:observation.challenge,evidence:observation.evidence,activeEpoch:intent.attestation.epoch};
  const lease={epoch:trust.activeEpoch,challenge:trust.challenge,evidence:trust.evidence};
  const active=()=>{
   const reply=exchange('check',lease);
   check(exactFields(reply,['epoch','exclusive','ownersFenced','independentCustody'])&&
    reply.epoch===lease.epoch&&reply.exclusive===true&&reply.ownersFenced===true&&reply.independentCustody===true);
   same();
   return trust;
  };
  const payload=retirementPayload(db,request,active(),clock());
  const signature=exchange('decide',{request,payload});
  const result=recordRetirement(db,{...request,signature},active,clock,record=>{
   const receipt={...record,policy},expected=hash(receipt);
   check(exchange('archive',receipt)===expected);
   // Acknowledgement alone cannot establish that the authenticated read path
   // returns this exact receipt. Recheck before the final lease check and COMMIT.
   const stored=exchange('retrieve',{pair:policy.pair,journalDigest:policy.journalDigest});
   check(exactFields(stored,['policy','request','recordedAt'])&&hash(stored)===expected);
   archive={trust,request:stored.request,recordedAt:stored.recordedAt};
   return true;
  });
  same();
  check(auditDisposition(path,archive,clock()).disposition==='VERIFIED_ARCHIVE');
  return result;
 }finally{db.close()}
}

export function authorityStatus(){
 function present(path){
  try{lstatSync(path);return true}catch(e){if(e.code==='ENOENT')return false;throw e}
 }
 const policyPresent=present(directory+'/disposition.json');
 const endpointPresent=present(endpoint);
 let policyValidated=false;
 if(policyPresent&&endpointPresent){
  try{installedBroker();policyValidated=true}catch{}
 }
 return {policyPresent,endpointPresent,policyValidated};
}

// Installed prospective reviews run on the dedicated controller process,
// after the inspection transaction closes. Only an authenticated WAITING
// allows another handoff. READY does not stand in for the lease or proof.
function prepareReview(exchange,context,binding,archive,unchanged){
 const {observation,previous,observations:samples,anchor,incident}=context;
 check(exactFields(context,['observation','previous','observations','anchor','incident']));
 check(Array.isArray(samples)&&samples.length===2&&Reflect.ownKeys(samples).length===3&&
  digest(samples[0])&&digest(samples[1])&&samples[0]!==samples[1]);
 check([anchor,incident].every(digest)&&!Object.hasOwn(observation,'decision')&&
  previous.finished<observation.started&&previous.challenge!==observation.challenge&&
  Number.isSafeInteger(archive.recordedAt)&&archive.recordedAt>0&&archive.recordedAt<observation.started&&
  archive.trust.challenge!==observation.challenge&&archive.trust.evidence!==observation.evidence);
 check(incidentReview(previous,null,null,previous.finished).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
 for(const {challenge,evidence,started,finished} of [previous,observation]){
  check(evidence===hash([challenge,anchor,incident,samples,started,finished]));
 }
 const {started,finished}=observation;
 const pause=new Int32Array(new SharedArrayBuffer(4));
 let last=0;
 function tick(){
  const at=Date.now();
  check(Number.isSafeInteger(at)&&at>=last&&at-started<50000&&unchanged()&&
   incidentReview(observation,null,null,at).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED');
  return last=at;
 }
 for(let i=0;i<100;i++){
  tick();
  const reply=exchange('prepareReview',{binding:{...binding},samples:[...samples],started,finished});
  const received=tick();
  if(reply==='READY')return;
  check(reply==='WAITING'&&received-started+500<50000);
  check(Atomics.wait(pause,0,0,500)==='timed-out'&&tick()>received);
 }
 throw Error('Review handoff expired');
}

// The archive comes from the independent store. Never reconstruct its timestamp
// or public pins from the database being audited.
export function reviewAuthority({policy,keys,exchange,installed=false},context,controller,adapter){
 const {observation,previous,anchor,incident}=context;
 check(anchor===policy.inventory&&incident===policy.journalDigest&&digest(controller)&&digest(adapter));
 const scope=installed?hash([policy,context]):null;
 const stored=exchange('retrieve',{pair:policy.pair,journalDigest:incident});
 check(exactFields(stored,['request','recordedAt','policy'])&&hash(stored.policy)===hash(policy));
 const {request,recordedAt}=stored;
 const archive={request,recordedAt,trust:{...keys,pair:policy.pair,journalDigest:incident,
  challenge:request.observation.challenge,evidence:request.observation.evidence,
  activeEpoch:request.attestation.epoch}};
 const binding={controller,adapter,inventory:anchor,journalDigest:incident,
  previousEvidence:previous.evidence,challenge:observation.challenge,evidence:observation.evidence};
 const unchanged=()=>!installed||scope===hash([policy,context]);
 let prepared=!installed,failed=false;
 return {
  archive,
  readTrust(){
   check(!failed&&unchanged());
   failed=true;
   // assessRequalification checks both the archive and current journal
   // before its first readTrust. No database handle is held while polling.
   if(!prepared)prepareReview(exchange,context,binding,archive,unchanged);
   const state=exchange('window',{...binding});
   check(unchanged()&&exactFields(state,['epoch','since','expires','exclusive','formerOwnersFenced','independentCustody']));
   prepared=true;
   failed=false;
   return {...binding,...state,observer:keys.observer,reviewer:keys.reviewer,coordinator:keys.coordinator};
  },
  collectProof(message){
   check(prepared&&!failed&&unchanged());
   failed=true;
   const proof=exchange('review',{message});
   check(unchanged());
   failed=false;
   return proof;
  }
 };
}
