import {generateKeyPairSync,createHash,sign,randomUUID} from 'node:crypto';
import {setup} from './rc64-disposition-fixture.mjs';
import {reviewMessage} from '../lib/requalification.mjs';
import {approved,authorityPayload} from '../lib/authority-approvals.mjs';

export const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin=k=>k.export({type:'spki',format:'der'}).toString('base64');
const signed=(k,text)=>sign(null,Buffer.from(text),k.privateKey).toString('hex');

export function fixture(t){
 const {archive,syntheticSigners}=setup(t);
 const {trust,request,recordedAt}=archive;
 const coordinator=generateKeyPairSync('ed25519');
 const {observer,reviewer}=syntheticSigners;
 const policy={inventory:hash('inventory'),journalDigest:trust.journalDigest,pair:trust.pair,
  observer:pin(trust.observer),reviewer:pin(trust.reviewer),disposition:pin(trust.disposition),
  broker:pin(generateKeyPairSync('ed25519').publicKey),coordinator:pin(coordinator.publicKey)};
 const receipt={policy,request,recordedAt};
 const {signature,...unsigned}=request;
 const {observation,...attest}=unsigned;
 const decide={request:unsigned,payload:authorityPayload(unsigned,policy,750)};
 const check={epoch:trust.activeEpoch,challenge:trust.challenge,evidence:trust.evidence};
 const lease=(action,data,nonce,body,at)=>({body,at,nonce,
  signature:signed(coordinator,JSON.stringify(['rc75/lease',action,nonce,hash(policy),hash(data),body,at]))});
 const run=(action,data,provider,clock=()=>750,stored=receipt)=>approved(action,data,policy,provider,clock,stored);
 return {receipt,run,signature,decide,check,lease,attest,archive,observer,reviewer,coordinator,
  sample:{observation,inventory:policy.inventory}};
}

export function reviewFixture(t){
 const {run,receipt,archive,observer,reviewer,coordinator,lease}=fixture(t);
 const {inventory:anchor,journalDigest:incident}=receipt.policy;
 const observations=[hash('a'),hash('b')];
 const sample=(started,finished)=>{
  const challenge=randomUUID();
  const evidence=hash([challenge,anchor,incident,observations,started,finished]);
  return {...archive.request.observation,challenge,evidence,started,finished};
 };
 const previous=sample(300,400),observation=sample(1400,1500);
 const context={anchor,incident,previous,observation,observations};
 const binding={controller:hash('process'),adapter:hash('build'),inventory:anchor,journalDigest:incident,
  previousEvidence:previous.evidence,challenge:observation.challenge,evidence:observation.evidence};
 const window={epoch:hash('new'),since:1300,expires:1900,exclusive:true,formerOwnersFenced:true,independentCustody:true};
 const trust={...binding,...window,observer:observer.publicKey,reviewer:reviewer.publicKey,coordinator:coordinator.publicKey};
 const message=reviewMessage(context,archive,trust,1550);
 const grant=signed(coordinator,message);
 const body=JSON.stringify(['rc64/observe',hash(message),grant]);
 const witness=signed(observer,body);
 const reviewedAt=1540;
 const review=signed(reviewer,JSON.stringify(['rc64/review',hash(body),witness,reviewedAt,'REVIEW_ONLY']));
 const proof={grant,witness,reviewedAt,review};
 return {coordinator,run,receipt,lease,binding,window,message,proof};
}
