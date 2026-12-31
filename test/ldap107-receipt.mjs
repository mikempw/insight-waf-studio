// Private, local reduction. The operator authenticates original grant and
// closure, inventory captures and event files separately. This reducer
// admits only the pinned trial implementation, never a deployable grant.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {ldapTarget107,ldapFixture107} from './ldap107-live.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const fail=()=>{throw Error('LDAP_COPY_RECEIPT_UNCONFIRMED')};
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
const source='a2bd867d359967b317cff501d85378e55969c220';
const trial='7310760ff8f427d13d6d020b7ce429a37cf4de6c2d41ce1ca26dd5809afe84b9';
const scope='b941180b897ad981f1ef8ecc3121f06bd10215c6273e8fe490e5fe2ed44f1004';
export function verifyLdapReceipt(grantBytes,side,files,proof){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  const slot=+side,step='ldap-copy',key=step+side;
  check(ldapFixture107()===scope);
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(grant.code===trial&&id!==trial&&names(proof,'source closure before after')&&proof.source===source);
  const {closure,before,after}=proof;
  check(Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  // Reconstruct the fixed result. Never return raw values, logs, LDAP
  // fields, encrypted markers or inventory captures from caller input.
  const result={result:'OBSERVED',status:'RESTORED',scope,version:'17.5.1.6',build:'0.0.25',modules:'apm,ltm',
   family:step,method:'tmsh-merge',template:'b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90',
   inverse:'634e4aa3d927a9c14a54db5de7266aa47c972219e80d9c5f44f15ae4a3605071',postStateInverse:'CLEAN',
   missingBind:'REJECTED 01071176:3',encryptedMarkerObserved:true,cleanup:true,disposableCopy:true,
   applianceLoggingVerified:false,authenticationVerified:false,offlineRollbackVerified:false,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
  const actions=['BEGIN','CREATE','REMOVE','RESTORED'];
  const frames=[[key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...actions.map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:scope}]),[key+'-result',result]];
  check(names(files,frames.map(([name])=>name).join(' ')));
  const stamps=frames.map(([name,value])=>{
   const raw=files[name],{at}=decode(raw);
   check(raw.equals(bytes({at,value})));
   return at;
  });
  const started=stamps[0],guards=stamps.slice(1,-1),finished=stamps.at(-1);
  // Two retained reads, two restored reads, and host reattachment each
  // have a mandatory quiet interval in the pinned guest and isolation code.
  check(stamps.every((at,i)=>time(at)&&(!i||at>stamps[i-1]))&&
   guards[2]-guards[1]>=2000&&guards[3]-guards[2]>=15000&&
   finished-guards[3]>=3000&&finished-started<2700000);
  check(time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
  const {inventory,journalDigest,pair}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(pair)&&pair.length===2&&pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   pair[0][1]!==pair[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=ldapTarget107(grant,side,step);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {version:'1.07',source,slot,grant:id,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}
