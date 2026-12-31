// Private, local reduction. The operator authenticates original grant and
// closure, inventory captures and event files separately. This reducer
// admits only the pinned trial implementation, never a deployable grant.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {wafSignatureTarget,wafSignatureFixture} from './waf107-signature-live.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const fail=()=>{throw Error('WAF_SIGNATURE_RECEIPT_UNCONFIRMED')};
const check=v=>{if(!v)fail()};
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const names=(v,list)=>Object.getPrototypeOf(v)===Object.prototype&&
 same(Reflect.ownKeys(v).sort(),list.split(' ').sort());
const time=n=>Number.isSafeInteger(n)&&n>0;
const bytes=v=>Buffer.from(JSON.stringify(v));
function decode(buf){
 check(Buffer.isBuffer(buf)&&buf.length>0&&buf.length<=16384);
 const decoded=JSON.parse(buf);
 check(buf.equals(bytes(decoded)));
 return decoded;
}
const source='dee85f410178deedb682a712d2ec701c31177bec';
const trial='ceeb7c34295c993285f9da8180f983522aa16a2f68b3a1903c4ccaa12a2ff9c9';
const scope='16694ce08021d0ec306cebde6b112320a3f33ec8b37e079e6ef5105091720d87';
export function verifySignatureReceipt(grantBytes,side,files,proof){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  const slot=+side,step='waf-signature',key=step+side;
  check(wafSignatureFixture()===scope);
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(grant.code===trial&&id!==trial&&names(proof,'source closure before after')&&proof.source===source);
  const {closure,before,after}=proof;
  check(Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  // Only the installed vendor revision varies. The exact policy bytes, override
  // and all proof limits are bound by the pinned guest and result envelope.
  const {revision}=decode(files[key+'-result']).value;
  check(typeof revision==='string'&&/^[1-9][0-9]{0,14}$/.test(revision));
  const result={result:'OBSERVED',status:'RESTORED',scope,version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
   family:step,method:'tmsh-json-load',proposal:'e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55',
   inverse:'2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49',signatureId:200104718,revision,
   installedVendor:true,selectedFieldsVerified:true,staging:false,blockingMode:'enabled',enforcementMode:'blocking',
   alarmAndBlockVerified:false,effectiveFlagsMatched:true,postStateInverse:'CLEAN',inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,
   offlineRollbackVerified:false,policyContentVerified:false,serviceAttached:false,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
  const actions=['BEGIN','IMPORT','REMOVE','RESTORED no'];
  const frames=[[key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...actions.map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:scope}]),[key+'-result',result]];
  check(names(files,frames.map(([name])=>name).join(' ')));
  const stamps=frames.map(([name,value])=>{
   const raw=files[name],{at}=decode(raw);
   check(raw.equals(bytes({at,value})));
   return at;
  });
  const started=stamps[0],guards=stamps.slice(1,-1),finished=stamps.at(-1);
  check(stamps.every((at,i)=>time(at)&&(!i||at>stamps[i-1]))&&guards[2]-guards[1]>=19000&&finished-guards.at(-1)>=3000&&finished-started<2700000);
  check(time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
  const {inventory,journalDigest,pair}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(pair)&&pair.length===2&&pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   pair[0][1]!==pair[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=wafSignatureTarget(grant,side,step);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {version:'1.07',source,slot,grant:id,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}
