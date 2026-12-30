// Test-only workflow94 operation. No user-provided declarations, provisioning,
// network service or writes to an original disk. The controller verifies the
// enrolled pair, current grant and isolated copy on every confirmation.
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {runInNewContext} from 'node:vm';
import {nativePath,openGuest} from '../lib/plan-runtime.mjs';
import {mode107Fixture,mode107Readback} from './waf107-mode.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('WAF_MERGE_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const spec=mode107Fixture();
const {change,base,rollback,proposal,version,build,modules}=spec;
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
const preamble=section('attended-waf.sh','unset LC_ALL','mode_is(){');
const reconcile=section('rc46-lab.sh','reconcile_asm(){','\ncleanup(){');
const guestBody=[read('../lib/live-guard.sh'),'(',
 "objects=('asm policy /Common/qa_guard')",'detached=yes','declaration='+proposal,
 'payload='+Buffer.from(change).toString('base64'),reconcile,read('attended-waf-export.sh'),
 preamble,mode107Readback(),read('waf107-merge.sh'),')'].join('\n');
const probe=read('../offline/src/probe.sh')+'\n'+interactive+'\nexec 3<&0 </dev/null';
export function wafMergeFixture(){
 check(!arguments.length&&interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  preamble.includes('owned(){')&&preamble.includes('approved(){')&&reconcile.includes('publish asm policy'));
 return hash(JSON.stringify(['107/isolated-asm-merge',spec,hash(probe),hash(guestBody),hash(read('../public/offline-worker.js'))]));
}
function reference(ref,slot,copy){
 check(ref&&Object.getPrototypeOf(ref)===Object.prototype);
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(hex)&&same(ref,{
  name:'F5BIGIP'+slot,modules:slot===1?modules:'apm,ltm',target,boot,config,point,running,saved,
  ...copy&&{disposableCopy:true}
 }));
}
export function wafMergeScope(side,step,ref){
 check(arguments.length===3&&side==='1'&&step==='waf-mode');
 reference(ref,1,true);
 return hash(JSON.stringify(['107/asm-merge-copy',side,step,ref,wafMergeFixture()]));
}
export function wafMergeTarget(grant,side,step){
 check(arguments.length===3&&grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===wafMergeScope(side,step,ref)&&Array.isArray(references)&&references.length===2);
 reference(references[0],1,false);
 reference(references[1],2,false);
 for(const key of ['target','boot','config','point'])check(references[0][key]!==references[1][key]);
 for(const key of ['boot','config','point'])check(references.every(r=>r[key]!==ref[key]));
 check(ref.target===references[0].target&&ref.saved===references[0].saved);
 return ref;
}
export function wafMergeProgram(ref){
 check(arguments.length===1);
 wafMergeScope('1','waf-mode',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,guestBody].join('\n');
}
export async function wafMergePreflight(){
 check(!arguments.length);
 const input=JSON.stringify({operation:'verify',mode:'merge',base,change,rollback,target:version,strict:true});
 const result=spawnSync(nativePath,['review','-'],{input,env:{},encoding:'utf8',windowsHide:true,timeout:15000});
 check(!result.error&&result.status===0);
 const ctx={TextDecoder,TextEncoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 await ctx.onmessage({data:{mode:9,base,change,target:version+'\n'+rollback,strict:true,network:''}});
 const tx=ctx.tx;
 check(same(tx,JSON.parse(result.stdout))&&tx.status==='PASS'&&tx.strict===true&&
  same(tx.change_report.sha256,{baseline:hash(base),proposal,network:null,rollback:hash(rollback)})&&
  tx.generated_rollback.script===rollback+'\n'&&tx.rollback_gate.verified===true&&
  tx.manual_rollback.matches_baseline===true&&tx.generated_rollback.matches_baseline===true&&
  tx.change_report.coverage_gaps===0&&tx.findings.length===0);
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
export async function wafMergeTrial(guest,confirm,reference){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,ref]=structuredClone([guest,reference]),program=wafMergeProgram(ref);
 const identity=transport(args,ref.target),key=hash(JSON.stringify([ref.target,ref.boot,ref.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,ref],[guest,reference])&&same(identity,transport(args,ref.target)));
 };
 await wafMergePreflight();
 await permit('BEGIN');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  check(await next()==='VERIFIED');
  await permit('LOAD');
  child.stdin.write('LOAD\n');
  const reading=await next();
  check(observed.has(reading)&&await next()==='INVERSE CLEAN');
  await permit(reading);
  await permit('REMOVE');
  child.stdin.end('REMOVE\n');
  const restored=await next();
  check(['RESTORED yes','RESTORED no'].includes(restored)&&(await lines.next()).done&&(await closed)[0]===0);
  await permit(restored);
  return {result:'OBSERVED',status:'RESTORED',scope:wafMergeFixture(),version,build,modules,
   proposal,inverse:hash(rollback),requested:'disabled',observed:reading.split(' ')[1],
   enforcementMode:observed.get(reading),matched:reading==='MODE disabled transparent',
   postStateInverse:'CLEAN',reconciled:restored==='RESTORED yes',cleanup:true,disposableCopy:true,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  child.stdin.end();
  await closed;
 }
}
