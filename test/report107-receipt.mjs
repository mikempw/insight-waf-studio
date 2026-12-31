// Local redaction only. The collector authenticates the original grant,
// its closure, the isolated before/after inventories and each journal
// file independently. No adapter, deployment decision or grant is issued.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {prebootLevelTarget107} from './level107-preboot.mjs';
import {secondLevelTarget107} from './level107-prerequisite.mjs';
import {moduleTarget,levelTarget107} from './module106-grant.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const stamp=n=>Number.isSafeInteger(n)&&n>0;
const fail=()=>{throw Error('ROW_RECEIPT_UNCONFIRMED')};
const check=v=>{if(!v)fail()};
function fields(obj,list){
 check(Object.getPrototypeOf(obj)===Object.prototype&&same(Reflect.ownKeys(obj).sort(),list.split(' ').sort()));
}
function decode(buf){
 check(Buffer.isBuffer(buf)&&buf.length>0&&buf.length<=16384);
 const value=JSON.parse(buf);
 check(buf.equals(bytes(value)));
 return value;
}

// Pin each original dispatch separately, never accept current HEAD, an
// operator-supplied implementation digest or a neighboring step as proof.
const pins={
 'report-survey':[
  ['561ee49d87f7db2d52a6683057f6b96cb3839727','4b5c66984a3e3cb76c113bd39685bb2774d6c1310909d00560244aa2603c8c6b','c273c072cf42ca87e25380d2beb247f8458b19357cc87b28f5984b42f69722ff'],
  ['561ee49d87f7db2d52a6683057f6b96cb3839727','4b5c66984a3e3cb76c113bd39685bb2774d6c1310909d00560244aa2603c8c6b','c273c072cf42ca87e25380d2beb247f8458b19357cc87b28f5984b42f69722ff']
 ],
 'report-lifecycle':[
  ['561ee49d87f7db2d52a6683057f6b96cb3839727','4b5c66984a3e3cb76c113bd39685bb2774d6c1310909d00560244aa2603c8c6b','d183cf72d6e8facb4b55b381d8997eb9826f5691c9e789bf1b87a4100a77268c'],
  ['561ee49d87f7db2d52a6683057f6b96cb3839727','4b5c66984a3e3cb76c113bd39685bb2774d6c1310909d00560244aa2603c8c6b','d183cf72d6e8facb4b55b381d8997eb9826f5691c9e789bf1b87a4100a77268c']
 ],
 'level-lifecycle':[
  ['7c461442afd6fbdb9508c186ca3019c2ed7d4401','e8954ff2c9911ba977676c5b86ec80df1a2862eee9e8b8a1ffabca62fe2a6a79','74e3e63da804c07909be35bd49720f0bffe720db08385ec3bb8d6d09eba46c6a'],
  ['7c461442afd6fbdb9508c186ca3019c2ed7d4401','e8954ff2c9911ba977676c5b86ec80df1a2862eee9e8b8a1ffabca62fe2a6a79','1511893e744f0c20561b4b8677312434fcc0f505630db0340371eb81a58ed07c']
 ]
};
const survey=[['mail',1],['missing-mail',1],['disabled',1],['baseline',2],['duplicate',3],['change',3],['restore',4],['cleanup',6]];
const events={
 'report-survey':['begin',...survey.map(([id])=>id),'complete'],
 'report-lifecycle':['BEGIN','MAIL','CREATE','CHANGE','RESTORE','DELETE','UNMAIL','RESTORED'],
 'level-lifecycle':['BEGIN','MINIMUM','NOMINAL','RESTORED']
};
const reportModules='afm,asm,avr,gtm,ltm';
const version='17.5.1.6',build='0.0.25';
const rejection=v=>typeof v==='string'&&/^REJECTED 01[0-9A-Fa-f]{6}:3$/.test(v);
function verdict(value,count){
 check(typeof value==='string'&&value.length<=96);
 if(rejection(value)||/^(?:CLEAN|INCONCLUSIVE|SUBMIT_(?:WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$/.test(value))return value;
 const match=/^STAGE_(?:SYNTAX(?:_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)@([1-9][0-9]?)$/.exec(value);
 check(match&&Number(match[1])<=count);
 return value;
}
function surveyResult(raw,scope){
 // Discarded validation controls deliberately retain genuine rejections,
 // staging failures and inconclusive verdicts, never the diagnostic text.
 const checks=survey.map(([id,n],i)=>({id,verdict:verdict(raw.checks[i].verdict,n)}));
 return {version,build,result:'OBSERVED',status:'DISCARDED',scope,modules:reportModules,
  disposableCopy:true,checks,validationOnly:true,cleanup:true,rollbackVerified:false,
  deliveryVerified:false,productionApproved:false,deploymentEnabled:false};
}
function reportResult(raw,scope){
 const {MISSING,DUPLICATE}=raw.controls;
 check(rejection(MISSING)&&rejection(DUPLICATE));
 return {result:'OBSERVED',status:'RESTORED',version,build,modules:reportModules,
  family:'report',scope,proposal:'90dfe26d9a9893f0b80bd6cf406a870bebbf75ef88898218df99a2f330c8ce63',
  inverse:'e522ece1e6decb948a9affd1c2c95d68749e2a34aa53d20fd0f16edffc768493',
  fixtureProposal:'ec248a1bdf4e4cfb6f8e8eae12f247ff8abab809df6a92b83c382841c80a5400',
  fixtureInverse:'43a7cc5312e1b2ce58b34e41085b17ce00cfd222bd26392a127bc62520cb9c80',
  controls:{MISSING,DUPLICATE},events:['MISSING','READY MAIL','MAIL_VALIDATED','READY CREATE','DUPLICATE','BASELINE',
   'READY CHANGE','READBACK','INVERSE_VALIDATED','READY RESTORE','BASELINE_RESTORED',
   'READY DELETE','MAIL_RESTORED','READY UNMAIL','RESTORED'],
  postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,
  trafficVerified:false,deliveryVerified:false,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
}
function levelResult(scope,slot){
 return {result:'OBSERVED',status:'RESTORED',version,build,modules:'asm,ltm',
  row:43,slot,scope,proposal:'171bdf628423a58ac683422797a56489c32a4bbb244ee5e51a46788fa7e3361e',
  inverse:'6d32ea72b2c4b7163b643aaf60cd54ff0ba5724acccfc3e39ff7a8bba87ffeac',
  module:'asm',before:'nominal',changed:'minimum',restored:'nominal',
  events:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY','INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'],
  validatedAndDiscarded:3,postStateInverse:'CLEAN',promptActive:true,sameBoot:true,
  runningMatched:true,savedMatched:true,cleanup:true,disposableCopy:true,
  provisioningVerified:true,rollbackVerified:true,restartVerified:false,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
}
// Pin only the reviewed preboot build. The historical same-boot receipts
// keep their own original source, trial, scope and grant schema.
const prebootPin=['7437cd40478debce791791e58081f5fe5cf0883c','764417e75ac64e359a7d1ab93d9f1fb36e78f65c27575121fd9d6969b7ea4825','1511893e744f0c20561b4b8677312434fcc0f505630db0340371eb81a58ed07c'];
function reduce(step,args){
 try{
  const [grantBytes,side,files,proof]=args;
  check(args.length===4&&['1','2'].includes(side));
  const slot=+side,key=step+side,level=step==='level-lifecycle';
  const grant=decode(grantBytes),id=hash(grantBytes);
  const second=level&&slot===2,preboot=second&&Object.hasOwn(grant,'asmBootProof');
  const [source,trial,scope]=preboot?prebootPin:pins[step][slot-1];
  check(/^[a-f0-9]{40}$/.test(source)&&digest(trial)&&digest(scope));
  fields(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'+(second?' asmIssued asmRequest':'')+(preboot?' asmBootProof':''));
  fields(proof,'source closure before after'+(second?' asm':''));
  const {closure,before,after}=proof;
  check(grant.code===trial&&proof.source===source&&Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  fields(grant.binding,'inventory journalDigest pair');
  const {inventory,journalDigest,pair}=grant.binding;
  check(digest(inventory)&&digest(journalDigest)&&Array.isArray(pair)&&pair.length===2&&
   pair.every(row=>Array.isArray(row)&&row.length===2&&row.every(digest))&&pair[0][1]!==pair[1][1]);
  for(const ref of grant.references)fields(ref,'name modules target boot saved running config point');
  const ref=second?(preboot?prebootLevelTarget107:secondLevelTarget107)(grant,side,step,scope,proof.asm):
   (level?levelTarget107:moduleTarget)(grant,side,step,scope);
  check(before!==after&&same(ref,before)&&same(ref,after));
  const raw=decode(files[key+'-result']).value;
  const result=level?levelResult(scope,slot):step==='report-survey'?surveyResult(raw,scope):reportResult(raw,scope);
  const frames=[[key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...events[step].map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:scope}]),[key+'-result',result]];
  fields(files,frames.map(([k])=>k).join(' '));
  const marks=frames.map(([name,value])=>{
   const item=files[name],{at}=decode(item);
   check(item.equals(bytes({at,value})));
   return at;
  });
  const started=marks[0],guards=marks.slice(1,-1),finished=marks.at(-1);
  check(marks.every((n,i)=>stamp(n)&&(!i||n>marks[i-1]))&&finished-guards.at(-1)>=3000);
  // Both lifecycle scripts must spend their required intervals observing a
  // stable post-state. The final released inventory has its own 3 s delay.
  if(level)check(guards[2]-guards[1]>=50000&&guards[3]-guards[2]>=50000);
  if(step==='report-lifecycle')check(guards[1]-guards[0]>=3000&&guards[4]-guards[3]>=3000&&
   guards[5]-guards[4]>=3000&&guards[7]-guards[6]>=15000);
  check(grant.expires>started+1050000&&finished<grant.expires);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  return {version:'1.07',source,step,row:level?43:42,slot,grant:id,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}
export function verifyReportSurveyReceipt(...args){return reduce('report-survey',args)}
export function verifyReportLifecycleReceipt(...args){return reduce('report-lifecycle',args)}
export function verifyLevelLifecycleReceipt(...args){return reduce('level-lifecycle',args)}
