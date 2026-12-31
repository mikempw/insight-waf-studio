// Private, local reduction. The operator authenticates original grant and
// closure, inventory captures and event files separately. This reducer
// admits only the pinned trial implementation, never a deployable grant.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {wafGraphTarget,wafGraphFixture} from './waf107-bind.mjs';
import {archivedWafGraph107} from './waf107-graph.mjs';
import {splitWaf107} from './waf107-split.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const fail=()=>{throw Error('WAF_PROJECTION_UNCONFIRMED')};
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
const approved=[
 ['e5189c958f156a48334e297f621ffb728bfa0e9f','5143c794368b41966f92934b1314eedfba4e27963fc55b6e161045787e802e15'],
 ['e5189c958f156a48334e297f621ffb728bfa0e9f','5143c794368b41966f92934b1314eedfba4e27963fc55b6e161045787e802e15']
];
export function verifyProjectedReceipt(grantBytes,side,files,proof){
 try{
  check(arguments.length===4&&['1','2'].includes(side));
  const slot=+side,step='waf-split',key=step+side;
  const [source,trial]=approved[slot-1];
  check(/^[0-9a-f]{40}$/.test(source)&&digest(trial));
  const grant=decode(grantBytes),id=hash(grantBytes);
  check(names(grant,'scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture'));
  check(grant.code===trial&&id!==trial&&names(proof,'source closure before after')&&proof.source===source);
  const {closure,before,after}=proof;
  check(Buffer.isBuffer(closure)&&closure!==grantBytes&&closure.equals(grantBytes));
  const graph=archivedWafGraph107();
  const {detached,service,version,build,modules}=splitWaf107();
  check(graph.fixedGraphRollbackVerified===true&&graph.trials[slot-1].model.serviceInverse===hash(service.rollback));
  const scope=wafGraphFixture();
  const result={result:'OBSERVED',status:'RESTORED',scope,version,build,modules,
   fixedGraphRollbackVerified:true,selectedFieldsVerified:true,
   policy:hash(detached.change),proposal:hash(service.change),inverse:hash(service.rollback),remove:hash(detached.rollback),
   enforcementModes:['transparent','transparent','transparent'],policyUnchanged:true,postStateInverses:['CLEAN','CLEAN'],
   reconciled:false,cleanup:true,disposableCopy:true,
   strictService:'REVIEW',offlineRollbackVerified:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
  const actions=['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED no'];
  const frames=[[key+'-intent',{side,step,fixture:grant.wizardFixture}],
   ...actions.map((action,i)=>[key+'-guard-'+(i+1),{action,fixture:scope}]),[key+'-result',result]];
  check(names(files,frames.map(([name])=>name).join(' ')));
  const stamps=frames.map(([name,value])=>{
   const raw=files[name],{at}=decode(raw);
   check(raw.equals(bytes({at,value})));
   return at;
  });
  const started=stamps[0],guards=stamps.slice(1,-1),finished=stamps.at(-1);
  check(stamps.every((at,i)=>time(at)&&(!i||at>stamps[i-1]))&&finished-guards.at(-1)>=3000&&finished-started<2700000);
  check(time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
  const {inventory,journalDigest,pair}=grant.binding;
  check(names(grant.binding,'inventory journalDigest pair')&&digest(inventory)&&digest(journalDigest)&&
   Array.isArray(pair)&&pair.length===2&&pair.every(p=>Array.isArray(p)&&p.length===2&&p.every(digest))&&
   pair[0][1]!==pair[1][1]);
  validateTrialGrant('workflow94',grant,grant.binding,started);
  const ref=wafGraphTarget(grant,side,step);
  check(before!==after&&same(ref,before)&&same(ref,after));
  return {version:'1.07',source,slot,grant:id,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result};
 }catch{return fail()}
}
