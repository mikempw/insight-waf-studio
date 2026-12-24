// Socket-activated on the original controller. No caller input, secrets,
// addresses, plan identifiers, decisions or journal writes cross this socket.
import {userInfo} from 'node:os';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {planFile,planSummary} from '../lib/rc91-recovery-plans.mjs';
import {protectedFile,sha} from '../lib/rc88-saved-config.mjs';
import {reviewPriority} from './rc91-offline-review.mjs';
import {studioEnrolled,withStudioReservation} from '../lib/rc91-studio-policy.mjs';
import {original} from './rc88-admission.mjs';

const check=ok=>{if(!ok)throw Error('Check unavailable')};
function review(binding){
 const root=userInfo().homedir+'/.local/state/insight-studio';
 const inventory=protectedFile(root+'/rc57-incidents/expectations.json',65536);
 check(sha(inventory)===binding.inventory);
 const path=root+'/'+planFile;
 const bytes=protectedFile(path,32768);
 const {preparedAt}=planSummary(root,binding,JSON.parse(inventory).targets);
 check(bytes.equals(protectedFile(path,32768)));
 const evidence=readFileSync(new URL('../test/rc91-ve-priority.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const {plans}=JSON.parse(bytes);
 return {digest:sha(bytes),preparedAt,evidence:sha(evidence),operations:plans.map(plan=>{
  const {version,build,modules,operation,pool,member,before,after,restore,probes,expectedOrigins,preconditions}=plan;
  return sha(JSON.stringify([version,build,modules,operation,pool,member,before,after,restore,probes,expectedOrigins,preconditions]));
 })};
}

export async function checkLocalAccess(read=original,inspect=review,model=reviewPriority,managed=false){
 const first=read();
 const {path,binding,summary:s}=first;
 check(s.quarantined===2&&s.dispositions===0&&s.controllerHolds===0&&s.recovery.openChanges===2&&
  s.recovery.missingPlans===2&&s.watermark<=Date.now());
 const reserve=work=>managed?withStudioReservation('local-check',work):withControllerLock(path,work);
 const result=await reserve(async()=>{
  check(same(first,read()));
  const before=inspect(binding);
  let blocked=false;
  try{await withControllerLock(path,()=>{})}catch(e){
   if(e.code!=='STUDIO_CONTROLLER_BUSY')throw e;
   blocked=true;
  }
  check(blocked);
  const offline=model();
  check(offline==='MODELED_PAIR_AND_DRIFT'&&same(before,inspect(binding))&&same(first,read()));
  const {preparedAt,evidence,operations}=before;
  return {preparedAt,evidence,operations,offline};
 });
 // Verify release by reacquiring on a new descriptor. Never imply an active
 // reservation, a remote management fence or permission to execute.
 await reserve(()=>check(same(first,read())));
 return {at:Date.now(),...result,...(managed?{policy:'STUDIO_PAIR'}:{}),lock:'TESTED_AND_RELEASED',status:'HOLD'};
}

if(import.meta.main){
 try{
  check(process.argv.length===2&&process.platform==='linux'&&process.getuid()>0);
  console.log(JSON.stringify(await checkLocalAccess(original,review,reviewPriority,studioEnrolled())));
 }catch(e){
  console.log(JSON.stringify({at:Date.now(),status:e.code==='STUDIO_CONTROLLER_BUSY'?'BUSY':'UNAVAILABLE'}));
 }
}
