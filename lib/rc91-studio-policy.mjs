// Controller-local trust for a fixed sandbox pair. The root-owned policy is
// also the system-wide lock object. It has no signing or disposition rights.
import {openSync,closeSync,lstatSync,fstatSync,readFileSync,realpathSync,constants as C} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {dirname} from 'node:path';
import {userInfo} from 'node:os';
import {isDeepStrictEqual as same} from 'node:util';
import {sha,protectedFile} from './rc88-saved-config.mjs';
import {planSummary,planFile} from './rc91-recovery-plans.mjs';
import {withControllerLock} from './rc88-controller-lock.mjs';
import {original} from './rc91-original-journal.mjs';
import {isInspection} from '../test/rc57-authority.mjs';

const directory='/etc/insight-studio';
const policy=directory+'/studio-pair.json';
const csr=directory+'/proxy.csr';
const check=ok=>{if(!ok)throw Error('Studio pair policy unavailable or changed')};
const identity=s=>[s.dev,s.ino,s.ctimeNs,s.size,s.mode,s.uid,s.gid,s.nlink];
const stat=p=>lstatSync(p,{bigint:true});
function protectedPath(p){
 check(realpathSync(p)===p);
 for(let parent=dirname(p);;parent=dirname(parent)){
  const dir=stat(parent);
  check(dir.isDirectory()&&dir.uid===0n&&(dir.mode&0o022n)===0n);
  if(parent==='/')break;
 }
 const file=stat(p);
 check(file.isFile()&&file.uid===0n&&file.nlink===1n&&file.size>0n&&file.size<=16384n&&
  (file.mode&0o022n)===0n);
 return identity(file);
}

const permissions=Object.freeze(['local-check','attended-inspection','encrypted-preservation','independent-disposition']);
function context(){
 const {homedir,uid,gid}=userInfo();
 check(process.platform==='linux'&&uid>0&&gid>0);
 const {binding,path,summary}=original();
 check(summary.quarantined===2&&summary.controllerHolds===0&&summary.recovery.openChanges===2&&
  summary.recovery.missingPlans===2&&summary.watermark<=Date.now());
 const root=homedir+'/.local/state/insight-studio';
 const manifest=protectedFile(root+'/rc57-incidents/expectations.json',65536);
 check(sha(manifest)===binding.inventory);
 const {targets,pins}=JSON.parse(manifest);
 const drafts=protectedFile(root+'/'+planFile,32768);
 planSummary(root,binding,targets);
 check(drafts.equals(protectedFile(root+'/'+planFile,32768)));
 const key=protectedPath(csr);
 const csrSha256=sha(readFileSync(csr));
 check(same(key,protectedPath(csr)));
 const enrollment=sha(JSON.stringify({schema:1,purpose:'controller-enrollment',csrSha256,binding}));
 const rules={schema:1,purpose:'studio-paired-management',uid,gid,enrollment,
  journalInode:stat(path).ino.toString(),drafts:sha(drafts),pairSize:2,
  permissions,
  deviceWrite:false,signing:false,release:false};
 return {path,pins,targets,rules};
}

// The policy is installed once by the OS administrator outside the source
// tree. A new journal, changed pair or changed draft cannot inherit it.
export async function proposeStudioPolicy(){
 const first=context();
 return withControllerLock(first.path,()=>{
  check(same(first,context()));
  return Buffer.from(JSON.stringify(first.rules));
 });
}

export function validateStudioPolicy(bytes,rules,operation){
 check(Buffer.isBuffer(bytes)&&bytes.equals(Buffer.from(JSON.stringify(rules))));
 check(rules.schema===1&&rules.purpose==='studio-paired-management'&&rules.pairSize===2&&
  rules.uid===process.getuid()&&rules.gid===process.getgid()&&
  /^[1-9][0-9]*$/.test(rules.journalInode)&&/^[0-9a-f]{64}$/.test(rules.enrollment)&&
  /^[0-9a-f]{64}$/.test(rules.drafts)&&same(rules.permissions,permissions)&&
  rules.deviceWrite===false&&rules.signing===false&&rules.release===false);
 check(operation==='local-check'||isInspection(operation)||operation==='archive88'||operation==='disposition65');
}

function lockPolicy(){
 const before=protectedPath(policy);
 const fd=openSync(policy,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 try{
  const file=fstatSync(fd,{bigint:true});
  check(same(before,identity(file))&&(file.mode&0o7777n)===0o640n&&file.gid===BigInt(process.getgid()));
  const lock=spawnSync('/usr/bin/flock',['-xn','-E','79','3'],{
   stdio:['ignore','ignore','ignore',fd],timeout:3000,env:{}});
  if(!lock.error&&lock.status===79)throw Object.assign(Error('Studio pair reserved'),{code:'STUDIO_CONTROLLER_BUSY'});
  check(!lock.error&&lock.status===0);
  const bytes=readFileSync(fd);
  const current=()=>check(same(before,identity(fstatSync(fd,{bigint:true})))&&same(before,protectedPath(policy)));
  current();
  return {bytes,current,close:()=>closeSync(fd)};
 }catch(error){closeSync(fd);throw error}
}

export async function withStudioReservation(operation,work,transport){
 return reserve(operation,work,transport,null);
}

// Storage is a distinct, attended maintenance authority. The read-only pair
// enrollment alone never permits a write. Both locks and the original
// incident state remain mandatory, including after the operation.
export function storageGrant(scope,inventory,expires){
 check(['growcopy94','groworiginal94'].includes(scope)&&/^[a-f0-9]{64}$/.test(inventory)&&
  Number.isSafeInteger(expires));
 return {scope,inventory,expires,target:'F5BIGIP2',directory:'/appdata',newKiB:33554432};
}
export function checkStorageGrant(scope,inventory){
 check(scope==='growcopy94'||scope==='groworiginal94');
 const file=directory+'/'+scope+'.json';
 const before=protectedPath(file);
 const grant=JSON.parse(readFileSync(file));
 const now=Date.now();
 check(same(before,protectedPath(file))&&same(grant,storageGrant(scope,inventory,grant.expires))&&
  grant.expires>now&&grant.expires-now<=900000);
 return grant;
}
export function withStorageReservation(scope,work,transport){
 const grant=checkStorageGrant(scope,original().binding.inventory);
 return reserve(scope,work,transport,grant);
}
// An administrator can authorize one bounded restoration exercise per
// enrolled VE. Neither this decision nor its results modify the old journal.
export function readRecoveryDecision(){
 const path=directory+'/sandbox-recovery94.json';
 const before=protectedPath(path);
 const bytes=readFileSync(path);
 check(same(before,protectedPath(path))&&(stat(path).mode&0o7777n)===0o640n);
 return JSON.parse(bytes);
}
export function validateRecoveryDecision(d,binding,now){
 const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
 check(d.schema===1&&d.action==='REBASE_SANDBOX_ONLY'&&d.historicalRecoveryVerified===false&&
  d.deploymentEnabled===false&&d.service==='qa_origin/priority/5-15-5'&&same(d.binding,binding)&&
  Number.isSafeInteger(d.issued)&&Number.isSafeInteger(d.expires)&&Number.isSafeInteger(now)&&
  d.issued<=now&&now<d.expires&&d.expires-d.issued<=1800000&&digest(d.code)&&
  Array.isArray(d.references)&&d.references.length===2&&binding.pair.length===2);
 for(const [i,r] of d.references.entries()){
  check(r.name==='F5BIGIP'+(i+1)&&r.modules===['asm,ltm','apm,ltm'][i]&&
   [r.target,r.running,r.saved,r.boot,r.config,r.point,r.restoreBoot,r.initialBoot].every(digest)&&
   binding.pair.some(([id])=>id===r.target)&&new Set([r.boot,r.restoreBoot,r.initialBoot]).size===3&&
   r.saved===r.restoreSaved&&r.saved===r.initialSaved&&r.licensedRestore===true);
 }
 for(const field of ['target','boot','config','point','restoreBoot','initialBoot'])
  check(d.references[0][field]!==d.references[1][field]);
 return d;
}
export function readSandboxClosure(){
 const path=directory+'/sandbox-closure94.json';
 if(!lstatSync(path,{throwIfNoEntry:false}))return null;
 const before=protectedPath(path);
 const bytes=readFileSync(path);
 check(same(before,protectedPath(path))&&(stat(path).mode&0o7777n)===0o640n);
 const result=JSON.parse(bytes);
 check(result&&typeof result==='object'&&!Array.isArray(result));
 return result;
}
export function withRecoveryReservation(work,transport){
 check(readSandboxClosure()===null);
 const read=()=>validateRecoveryDecision(readRecoveryDecision(),original().binding,Date.now());
 const grant=read();
 return reserve('recover94',work,transport,grant);
}

// A new sandbox exercise requires a separate bounded grant. It never
// acquires deployment rights or rewrites the historical incident journal.
export function trialGrant(scope){
 check(['ha94','workflow94','waf94','wafcopy94'].includes(scope));
 const path=directory+'/'+scope+'.json';
 const before=protectedPath(path);
 const grant=JSON.parse(readFileSync(path));
 check(same(before,protectedPath(path))&&(stat(path).mode&0o7777n)===0o640n);
 return validateTrialGrant(scope,grant,original().binding,Date.now());
}
export function validateTrialGrant(scope,d,binding,now){
 const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
 check(['ha94','workflow94','waf94','wafcopy94'].includes(scope)&&d.scope===scope&&d.schema===1&&
  (['waf94','wafcopy94'].includes(scope)?d.service==='qa_guard/lifecycle/enabled-disabled-enabled'&&
   d.wizardFixture==='f08a9cd181ce5d2f41fc7fa13940f97bfc8b7ce0d957b0abc79081a01466672d':
   d.service==='qa_origin/priority/5-15-5')&&d.deploymentEnabled===false&&
  same(d.binding,binding)&&Number.isSafeInteger(d.issued)&&Number.isSafeInteger(d.expires)&&
  Number.isSafeInteger(now)&&d.issued<=now&&now<d.expires&&d.expires-d.issued<=2700000&&
  d.disposableCopies===(scope==='ha94'||scope==='wafcopy94')&&digest(d.code)&&Array.isArray(d.references)&&d.references.length===2);
 for(const [i,r] of d.references.entries()){
  const copy=scope==='wafcopy94'&&i===1;
  check(copy?r.disposableCopy===true&&['apm,ltm','asm,ltm'].includes(r.modules):
   !Object.hasOwn(r,'disposableCopy')&&r.modules===['asm,ltm','apm,ltm'][i]);
  check(r.name==='F5BIGIP'+(i+1)&&
   [r.target,r.running,r.saved,r.boot,r.config,r.point].every(digest)&&binding.pair.some(([id])=>id===r.target));
 }
 for(const field of ['target','boot','config','point'])check(d.references[0][field]!==d.references[1][field]);
 return d;
}
export function withTrialReservation(scope,work,transport){
 const grant=trialGrant(scope);
 return reserve(scope,()=>work(grant),transport,grant);
}

async function reserve(operation,work,transport,grant){
 const lease=lockPolicy();
 try{
  const state=context();
  const verify=()=>{
   lease.current();
   if(grant){
    validateStudioPolicy(lease.bytes,state.rules,'local-check');
    if(['ha94','workflow94','waf94','wafcopy94'].includes(operation)){
     check(readSandboxClosure()&&same(grant,trialGrant(operation)));
     check(state.targets.every((t,i)=>sha(t.host)===grant.references[i].target));
    }else if(operation==='recover94'){
     const {binding}=original();
     check(readSandboxClosure()===null&&same(grant,validateRecoveryDecision(readRecoveryDecision(),binding,Date.now())));
     check(state.targets.every((t,i)=>sha(t.host)===grant.references[i].target));
    }else check(same(grant,checkStorageGrant(operation,original().binding.inventory)));
   }else validateStudioPolicy(lease.bytes,state.rules,operation);
   check(same(state,context()));
   if(operation!=='local-check'){
    check(transport&&state.targets.some(t=>t.host===transport.host));
    const file=stat(transport.pins);
    check(file.isFile()&&file.size<=65536n&&sha(readFileSync(transport.pins))===state.pins);
   }
  };
  verify();
  return await withControllerLock(state.path,async()=>{
   verify();
   const value=await work();
   verify();
   return value;
  });
 }finally{lease.close()}
}

// Never fall back to the legacy controller lock after an enrollment file
// disappears. An existing enrollment directory requires a valid policy.
export function studioEnrolled(){
 return lstatSync(directory,{throwIfNoEntry:false})!==undefined||
  lstatSync(userInfo().homedir+'/.local/state/insight-studio/'+planFile,{throwIfNoEntry:false})!==undefined;
}
export async function checkStudioReservation(){
 return withStudioReservation('local-check',()=>{
  let second;
  try{second=lockPolicy()}catch(e){
   if(e.code==='STUDIO_CONTROLLER_BUSY')return true;
   throw e;
  }
  second.close();
  throw Error('Studio exclusion failed');
 });
}
