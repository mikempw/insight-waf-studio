// Test-only workflow94 operation. No user-provided declarations, provisioning,
// network service or writes to an original disk. The controller verifies the
// enrolled pair, current grant and isolated copy on every confirmation.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {openGuest} from '../lib/plan-runtime.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {explicitGuardPreflight,explicitScope} from './attended-waf-explicit.mjs';
import {mode107Readback} from './waf107-mode.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('WAF_POLICY_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const {detached,version,build,modules}=splitWaf107();
const {change,rollback,declaration}=detached;
const proposal=hash(change),inverse=hash(rollback);
const observed=new Map([['MODE disabled transparent','transparent'],['MODE enabled blocking','blocking']]);
function section(name,from,to){
 const source=read(name);
 const i=source.indexOf(from),j=source.indexOf(to,i);
 check(i>=0&&j>i&&source.lastIndexOf(from)===i);
 return source.slice(i,j);
}
const interactive=read('../offline/src/interactive.sh')
 .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
 .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
const preamble=section('attended-waf.sh','unset LC_ALL','\nrestore(){');
const reconcile=section('rc46-lab.sh','reconcile_asm(){','\ncleanup(){');
const recovery=section('waf107-merge.sh','nominal(){','\nfinish(){')
 .replace('seen["asm"]!=1 || seen["ltm"]!=1','seen["asm"]!=1 || seen["ltm"]!=1 || seen["apm"]!=1')
 .replaceAll('sleep 3\n','sleep 3 || return 1\n')
 .replaceAll('sleep 2\n','sleep 2 || return 1\n');
const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
 .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
const guestBody=[lock,'(',
 "objects=('asm policy /Common/qa_guard')",'detached=yes','declaration='+hash(declaration),
 "create='"+change+"'",'payload='+Buffer.from(declaration).toString('base64'),
 reconcile,read('attended-waf-export.sh'),preamble,mode107Readback(),recovery,read('waf107-policy.sh'),')'].join('\n');
const probe=read('../offline/src/probe.sh')+'\n'+interactive+'\nexec 3<&0 </dev/null';
export function wafPolicyFixture(){
 check(!arguments.length&&interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  preamble.includes('owned(){')&&preamble.includes('approved(){')&&preamble.includes('readback(){')&&
  reconcile.includes('publish asm policy')&&recovery.includes('seen["apm"]!=1')&&
  !/load sys config merge file|modify sys provision|delete security bot-defense|commit_priority/.test(guestBody)&&
  proposal==='9428286631d0d8df255bf28b8a2544a8287ddeefede8320dd9fe47c7661db33f'&&
  inverse==='2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49');
 return hash(JSON.stringify(['107/standalone-asm-policy',version,build,modules,detached,explicitScope,
  hash(probe),hash(guestBody),hash(read('../public/offline-worker.js'))]));
}
function reference(ref,slot,copy){
 check(ref&&Object.getPrototypeOf(ref)===Object.prototype);
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(hex)&&same(ref,{
  name:'F5BIGIP'+slot,modules:copy||slot===1?modules:'apm,ltm',target,boot,config,point,running,saved,
  ...copy&&{disposableCopy:true}
 }));
}
export function wafPolicyScope(side,step,ref){
 check(arguments.length===3&&['1','2'].includes(side)&&step==='waf-policy');
 reference(ref,+side,true);
 return hash(JSON.stringify(['107/asm-policy-copy',side,step,ref,wafPolicyFixture()]));
}
export function wafPolicyTarget(grant,side,step){
 check(arguments.length===3&&grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===wafPolicyScope(side,step,ref)&&Array.isArray(references)&&references.length===2);
 reference(references[0],1,false);
 reference(references[1],2,false);
 for(const key of ['target','boot','config','point'])check(references[0][key]!==references[1][key]);
 for(const key of ['boot','config','point'])check(references.every(r=>r[key]!==ref[key]));
 const original=references[+side-1];
 // Slot 1 retains ASM provisioning from its original disk. Slot 2 has
 // a new observed ASM/LTM baseline after separate copy-only provisioning.
 check(ref.target===original.target&&(side==='1'?ref.saved===original.saved:ref.running!==original.running));
 return ref;
}
export function wafPolicyProgram(ref){
 check(arguments.length===1);
 wafPolicyScope(ref.name.slice(-1),'waf-policy',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,guestBody].join('\n');
}
export async function wafPolicyPreflight(){
 check(!arguments.length);
 const control=await explicitGuardPreflight();
 check(same(control,{status:'OFFLINE_ONLY',scope:explicitScope,proposal,inverse,modeledRollback:true,
  existingPolicyMerge:'BLOCK',productionApproved:false,deploymentEnabled:false}));
}
function transport(args,target){
 check(Array.isArray(args)&&typeof args[8]==='string'&&typeof args[4]==='string');
 const address=args[8].slice(5),socket=args[4];
 check(isIPv4(address)&&hash(address)===target&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address]));
 const s=lstatSync(socket);
 check(realpathSync(socket)===socket&&s.isSocket()&&s.uid===process.getuid()&&(s.mode&0o077)===0);
 return [s.dev,s.ino];
}
const used=new Set();
export async function wafPolicyTrial(guest,confirm,reference){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,ref]=structuredClone([guest,reference]),program=wafPolicyProgram(ref);
 const identity=transport(args,ref.target),key=hash(JSON.stringify([ref.target,ref.boot,ref.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,ref],[guest,reference])&&same(identity,transport(args,ref.target)));
 };
 await wafPolicyPreflight();
 await permit('BEGIN');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  check(await next()==='VERIFIED POLICY');
  await permit('CREATE');
  child.stdin.write('CREATE\n');
  const reading=await next();
  check(observed.has(reading)&&await next()==='INVERSE CLEAN');
  await permit(reading);
  await permit('REMOVE');
  child.stdin.end('REMOVE\n');
  const restored=await next();
  check(['RESTORED yes','RESTORED no'].includes(restored)&&(await lines.next()).done&&(await closed)[0]===0);
  await permit(restored);
  return {result:'OBSERVED',status:'RESTORED',scope:wafPolicyFixture(),version,build,modules,
   family:'waf-policy',method:'tmsh-create',proposal,inverse,requested:'disabled',observed:reading.split(' ')[1],
   enforcementMode:observed.get(reading),matched:reading==='MODE disabled transparent',
   exportModeCompared:true,identityVerified:true,policyContentVerified:false,
   offlineRollbackVerified:true,postStateInverse:'CLEAN',inverseOnly:restored==='RESTORED no',reconciled:restored==='RESTORED yes',cleanup:true,disposableCopy:true,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [status]=await closed;
  if(status!==0)console.error('WAF policy trial unconfirmed',Number.isInteger(status)?status:'transport');
 }
}
